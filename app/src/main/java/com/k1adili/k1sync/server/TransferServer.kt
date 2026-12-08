package com.k1adili.k1sync.server

import android.content.res.AssetManager
import android.net.Uri
import android.util.Base64
import com.k1adili.k1sync.data.TransferStorage
import com.k1adili.k1sync.util.Diagnostics
import fi.iki.elonen.NanoHTTPD
import fi.iki.elonen.NanoHTTPD.IHTTPSession
import fi.iki.elonen.NanoHTTPD.Method
import fi.iki.elonen.NanoHTTPD.Response
import fi.iki.elonen.NanoHTTPD.Response.Status
import fi.iki.elonen.NanoHTTPD.newFixedLengthResponse
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap

/**
 * معادل app.py: همان مسیر تصادفی، محدودیت به شبکهٔ محلی، PIN اختیاری،
 * API فهرست/آپلود/دانلود و هدر Referrer-Policy.
 */
class TransferServer(
    port: Int,
    private val downloadDir: File,
    val accessPath: String,
    private val pin: String,
    private val assets: AssetManager,
    private val onFilesChanged: () -> Unit,
) : NanoHTTPD(port) {

    private val sessions = ConcurrentHashMap.newKeySet<String>()
    private val random = SecureRandom()
    private val indexHtml: String by lazy {
        assets.open("web/index.html").use { String(it.readBytes(), Charsets.UTF_8) }
    }
    private val fontCache = ConcurrentHashMap<String, ByteArray>()

    // جلوگیری از حدس زدن مسیر کوتاه: پس از چند مسیر غلط، آن IP موقتاً مسدود می‌شود
    private val pathMisses = ConcurrentHashMap<String, Int>()
    private val blockedUntil = ConcurrentHashMap<String, Long>()

    // محدودیت تلاش ناموفق برای PIN
    private var failures = 0
    private var lockedUntil = 0L
    private val pinLock = Any()

    override fun serve(session: IHTTPSession): Response {
        val response = try {
            route(session)
        } catch (e: Throwable) {
            Diagnostics.log("serve", e, "uri=${session.uri}")
            text(Status.INTERNAL_ERROR, "خطای داخلی سرور.")
        }
        response.addHeader("Referrer-Policy", "no-referrer")
        return response
    }

    private fun route(session: IHTTPSession): Response {
        if (!NetUtils.isLocalAddress(session.remoteIpAddress.orEmpty())) {
            return text(Status.FORBIDDEN, "403")
        }
        val ip = session.remoteIpAddress.orEmpty()
        val now = System.currentTimeMillis()
        blockedUntil[ip]?.let { until ->
            if (now < until) return text(Status.FORBIDDEN, "403")
            blockedUntil.remove(ip)
            pathMisses.remove(ip)
        }
        val uri = session.uri
        val method = session.method

        if (method == Method.GET && uri.startsWith("/static/")) {
            return staticFont(uri.removePrefix("/static/"))
        }

        val prefix = "/$accessPath"
        if (uri == prefix) {
            return redirect("$prefix/")
        }
        if (!uri.startsWith("$prefix/")) {
            if (uri != "/favicon.ico") {
                val count = pathMisses.merge(ip, 1) { a, b -> a + b } ?: 1
                if (count >= MAX_PATH_MISSES) blockedUntil[ip] = now + PATH_BLOCK_MILLIS
            }
            return text(Status.NOT_FOUND, "404")
        }
        pathMisses.remove(ip)
        val sub = uri.removePrefix(prefix) // همیشه با «/» شروع می‌شود

        if (sub == "/" && method == Method.GET) return index()
        if (sub == "/api/unlock" && method == Method.POST) return unlock(session)

        if (pin.isNotEmpty() && !isAuthorized(session)) {
            return error(Status.UNAUTHORIZED, "ابتدا کد دسترسی را وارد کنید.")
        }

        return when {
            sub == "/api/files" && method == Method.GET -> listFiles()
            sub == "/api/upload" && method == Method.POST -> upload(session)
            sub.startsWith("/download/") && method == Method.GET ->
                download(sub.removePrefix("/download/"))
            else -> text(Status.NOT_FOUND, "404")
        }
    }

    // ---- صفحه و فایل‌های ثابت ----

    private fun index(): Response {
        val html = indexHtml.replace("__BASE__", "/$accessPath")
        return newFixedLengthResponse(Status.OK, "text/html; charset=utf-8", html).apply {
            addHeader("Cache-Control", "no-store")
        }
    }

    private fun staticFont(name: String): Response {
        if (name != "Vazirmatn-Regular.woff2" && name != "Vazirmatn-Bold.woff2") {
            return text(Status.NOT_FOUND, "404")
        }
        val bytes = fontCache.getOrPut(name) { assets.open("web/$name").use { it.readBytes() } }
        return newFixedLengthResponse(
            Status.OK, "font/woff2", ByteArrayInputStream(bytes), bytes.size.toLong(),
        ).apply { addHeader("Cache-Control", "public, max-age=86400") }
    }

    // ---- PIN ----

    private fun isAuthorized(session: IHTTPSession): Boolean {
        val cookie = session.headers["cookie"] ?: return false
        val token = cookie.split(';')
            .map { it.trim() }
            .firstOrNull { it.startsWith("$COOKIE_NAME=") }
            ?.substringAfter('=') ?: return false
        return token in sessions
    }

    private fun unlock(session: IHTTPSession): Response {
        if (pin.isEmpty()) return json(Status.OK, JSONObject().put("ok", true))
        synchronized(pinLock) {
            if (System.currentTimeMillis() < lockedUntil) {
                return error(Status.FORBIDDEN, "تلاش‌های ناموفق زیاد بود؛ کمی بعد دوباره امتحان کنید.", closeConnection = true)
            }
        }
        val body = readSmallBody(session, MAX_JSON_BYTES)
            ?: return error(Status.BAD_REQUEST, "درخواست نامعتبر است.", closeConnection = true)
        val submitted = try {
            JSONObject(body).optString("pin", "")
        } catch (_: Exception) {
            ""
        }
        val ok = MessageDigest.isEqual(submitted.toByteArray(Charsets.UTF_8), pin.toByteArray(Charsets.UTF_8))
        if (!ok) {
            synchronized(pinLock) {
                failures++
                if (failures >= MAX_FAILURES) {
                    lockedUntil = System.currentTimeMillis() + LOCK_MILLIS
                    failures = 0
                }
            }
            return error(Status.FORBIDDEN, "کد دسترسی نادرست است.")
        }
        synchronized(pinLock) { failures = 0 }
        val token = newToken()
        sessions.add(token)
        return json(Status.OK, JSONObject().put("ok", true)).apply {
            addHeader("Set-Cookie", "$COOKIE_NAME=$token; Path=/$accessPath; HttpOnly; SameSite=Strict")
        }
    }

    // ---- فایل‌ها ----

    private fun listFiles(): Response {
        val array = JSONArray()
        for (item in TransferStorage.list(downloadDir)) {
            array.put(
                JSONObject()
                    .put("name", item.name)
                    .put("size", item.size)
                    .put("url", "/$accessPath/download/${Uri.encode(item.name)}"),
            )
        }
        return json(Status.OK, array)
    }

    /** بدنهٔ درخواست خود فایل است (نه multipart) و مستقیم روی دیسک نوشته می‌شود. */
    private fun upload(session: IHTTPSession): Response {
        val length = session.headers["content-length"]?.toLongOrNull()
        if (length == null || length < 0) {
            return error(Status.BAD_REQUEST, "فایلی برای ارسال انتخاب نشده است.", closeConnection = true)
        }
        val name = session.parameters["name"]?.firstOrNull().orEmpty()
        val temp = try {
            TransferStorage.newTempFile(downloadDir)
        } catch (_: IOException) {
            return error(Status.INTERNAL_ERROR, "ساخت فایل موقت ممکن نیست.", closeConnection = true)
        }
        try {
            copyExactly(session.inputStream, temp, length)
        } catch (e: Throwable) {
            temp.delete()
            Diagnostics.log("upload", e, "name=$name length=$length")
            return error(Status.INTERNAL_ERROR, "دریافت فایل ناقص ماند (فضای حافظه یا اتصال را بررسی کنید).", closeConnection = true)
        }
        val saved = TransferStorage.commit(downloadDir, temp, name)
        if (saved == null) {
            temp.delete()
            Diagnostics.log("commit", null, "rename failed name=$name")
            return error(Status.INTERNAL_ERROR, "ذخیرهٔ فایل ناموفق بود.")
        }
        onFilesChanged()
        return json(Status.OK, JSONObject().put("saved", JSONArray().put(saved.name)))
    }

    private fun download(name: String): Response {
        val file = TransferStorage.resolve(downloadDir, name) ?: return text(Status.NOT_FOUND, "404")
        val stream = try {
            FileInputStream(file)
        } catch (_: IOException) {
            return text(Status.NOT_FOUND, "404")
        }
        val encoded = URLEncoder.encode(file.name, "UTF-8").replace("+", "%20")
        val fallback = file.name.map { if (it.code in 32..126 && it != '"' && it != '\\') it else '_' }
            .joinToString("")
        return newFixedLengthResponse(Status.OK, "application/octet-stream", stream, file.length()).apply {
            addHeader("Content-Disposition", "attachment; filename=\"$fallback\"; filename*=UTF-8''$encoded")
            addHeader("Cache-Control", "no-store")
        }
    }

    // ---- ابزارها ----

    private fun copyExactly(input: java.io.InputStream, target: File, length: Long) {
        target.outputStream().buffered(BUFFER_SIZE).use { out ->
            val buffer = ByteArray(BUFFER_SIZE)
            var remaining = length
            while (remaining > 0) {
                val n = input.read(buffer, 0, minOf(buffer.size.toLong(), remaining).toInt())
                if (n < 0) throw IOException("اتصال قطع شد")
                out.write(buffer, 0, n)
                remaining -= n
            }
        }
    }

    private fun readSmallBody(session: IHTTPSession, max: Int): String? {
        val length = session.headers["content-length"]?.toIntOrNull() ?: return null
        if (length < 0 || length > max) return null
        val buffer = ByteArray(length)
        var read = 0
        val input = session.inputStream
        while (read < length) {
            val n = input.read(buffer, read, length - read)
            if (n < 0) return null
            read += n
        }
        return String(buffer, Charsets.UTF_8)
    }

    private fun newToken(): String {
        val bytes = ByteArray(32)
        random.nextBytes(bytes)
        return Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    }

    private fun text(status: Status, message: String): Response =
        newFixedLengthResponse(status, "text/plain; charset=utf-8", message)

    private fun json(status: Status, value: Any): Response =
        newFixedLengthResponse(status, "application/json; charset=utf-8", value.toString()).apply {
            addHeader("Cache-Control", "no-store")
        }

    /** اگر بدنهٔ درخواست خوانده نشده، اتصال بسته می‌شود تا درخواست بعدی خراب نشود. */
    private fun error(status: Status, message: String, closeConnection: Boolean = false): Response =
        json(status, JSONObject().put("error", message)).apply {
            if (closeConnection) addHeader("Connection", "close")
        }

    private fun redirect(location: String): Response =
        newFixedLengthResponse(Status.REDIRECT_SEE_OTHER, "text/plain; charset=utf-8", "").apply {
            addHeader("Location", location)
        }

    companion object {
        const val COOKIE_NAME = "k1s"
        private const val BUFFER_SIZE = 64 * 1024
        private const val MAX_JSON_BYTES = 4096
        private const val MAX_FAILURES = 5
        private const val LOCK_MILLIS = 60_000L
        private const val MAX_PATH_MISSES = 15
        private const val PATH_BLOCK_MILLIS = 5 * 60_000L
        private const val PATH_LENGTH = 5
        // بدون حروف شبیه هم (۰/o، ۱/l/i) تا تایپ روی کامپیوتر راحت باشد
        private const val PATH_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"

        /** مسیر کوتاه ۵ کاراکتری (حدود ۲۸ میلیون حالت) به‌جای token_urlsafe(32). */
        fun generateAccessPath(): String {
            val random = SecureRandom()
            return buildString {
                repeat(PATH_LENGTH) { append(PATH_ALPHABET[random.nextInt(PATH_ALPHABET.length)]) }
            }
        }
    }
}
