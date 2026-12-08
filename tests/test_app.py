from io import BytesIO
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app as app_module
from app import create_app


class TransferAppTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.app = create_app(download_dir=self.temp_dir.name, access_pin="")
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()
        self.base_path = "/{}".format(self.app.config["ACCESS_PATH"])

    def route(self, path):
        return self.base_path + path

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_uploads_multiple_files_and_resolves_duplicate_names(self):
        response = self.client.post(
            self.route("/api/upload"),
            data={
                "files": [
                    (BytesIO(b"first"), "notes.txt"),
                    (BytesIO(b"second"), "notes.txt"),
                ]
            },
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["saved"], ["notes.txt", "notes (1).txt"])
        self.assertEqual(Path(self.temp_dir.name, "notes (1).txt").read_bytes(), b"second")

    def test_upload_sanitizes_path_and_downloads_saved_file(self):
        response = self.client.post(
            self.route("/api/upload"),
            data={"files": (BytesIO(b"safe"), "..\\..\\private.txt")},
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 200)
        filename = response.json["saved"][0]
        self.assertNotIn("\\", filename)
        download = self.client.get(self.route("/download/" + filename))
        self.assertEqual(download.data, b"safe")
        download.close()

    def test_pin_protects_files_until_unlocked(self):
        protected = create_app(download_dir=self.temp_dir.name, access_pin="4321")
        protected.config["TESTING"] = True
        client = protected.test_client()

        base_path = "/{}".format(protected.config["ACCESS_PATH"])
        self.assertEqual(client.get(base_path + "/api/files").status_code, 401)
        self.assertEqual(
            client.post(
                base_path + "/api/uploads",
                json={"id": "d" * 32, "name": "locked.bin", "size": 1},
            ).status_code,
            401,
        )
        self.assertEqual(client.get(base_path + "/qr.png").status_code, 200)
        self.assertEqual(client.post(base_path + "/api/unlock", json={"pin": "0000"}).status_code, 403)
        self.assertEqual(client.post(base_path + "/api/unlock", json={"pin": "4321"}).status_code, 200)
        self.assertEqual(client.get(base_path + "/api/files").status_code, 200)

    def test_large_upload_is_not_rejected_by_an_application_size_limit(self):
        response = self.client.post(
            self.route("/api/upload"),
            data={"files": (BytesIO(b"x" * (2 * 1024 * 1024)), "large.bin")},
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(Path(self.temp_dir.name, "large.bin").stat().st_size, 2 * 1024 * 1024)

    def test_chunked_upload_resumes_after_partial_transfer(self):
        upload_id = "a" * 32
        start = self.client.post(
            self.route("/api/uploads"),
            json={"id": upload_id, "name": "resumable.bin", "size": 6},
        )
        self.assertEqual(start.status_code, 200)
        self.assertEqual(start.json, {"offset": 0, "complete": False})

        first_chunk = self.client.post(
            self.route("/api/uploads/{}/chunk?offset=0".format(upload_id)),
            data=b"abc",
            content_type="application/octet-stream",
        )
        self.assertEqual(first_chunk.status_code, 200)
        self.assertEqual(first_chunk.json, {"offset": 3, "complete": False})

        status = self.client.get(self.route("/api/uploads/{}/status".format(upload_id)))
        self.assertEqual(status.json, {"offset": 3, "complete": False})
        resumed = self.client.post(
            self.route("/api/uploads"),
            json={"id": upload_id, "name": "resumable.bin", "size": 6},
        )
        self.assertEqual(resumed.json, {"offset": 3, "complete": False})

        final_chunk = self.client.post(
            self.route("/api/uploads/{}/chunk?offset=3".format(upload_id)),
            data=b"def",
            content_type="application/octet-stream",
        )
        self.assertEqual(
            final_chunk.json,
            {"offset": 6, "complete": True, "saved": "resumable.bin"},
        )
        self.assertEqual(Path(self.temp_dir.name, "resumable.bin").read_bytes(), b"abcdef")
        self.assertEqual(
            self.client.get(
                self.route("/api/uploads/{}/status".format(upload_id))
            ).json,
            {"offset": 6, "complete": True, "saved": "resumable.bin"},
        )

    def test_chunked_upload_rejects_wrong_offsets_and_metadata(self):
        upload_id = "b" * 32
        start = self.client.post(
            self.route("/api/uploads"),
            json={"id": upload_id, "name": "offset.bin", "size": 4},
        )
        self.assertEqual(start.status_code, 200)
        self.client.post(
            self.route("/api/uploads/{}/chunk?offset=0".format(upload_id)),
            data=b"ab",
            content_type="application/octet-stream",
        )

        wrong_offset = self.client.post(
            self.route("/api/uploads/{}/chunk?offset=0".format(upload_id)),
            data=b"ab",
            content_type="application/octet-stream",
        )
        self.assertEqual(wrong_offset.status_code, 409)
        self.assertEqual(wrong_offset.json["offset"], 2)

        wrong_metadata = self.client.post(
            self.route("/api/uploads"),
            json={"id": upload_id, "name": "other.bin", "size": 4},
        )
        self.assertEqual(wrong_metadata.status_code, 409)

    def test_chunked_upload_completes_empty_files(self):
        upload_id = "c" * 32
        start = self.client.post(
            self.route("/api/uploads"),
            json={"id": upload_id, "name": "empty.bin", "size": 0},
        )
        self.assertEqual(start.status_code, 200)

        response = self.client.post(
            self.route("/api/uploads/{}/chunk?offset=0".format(upload_id)),
            data=b"",
            content_type="application/octet-stream",
        )
        self.assertEqual(
            response.json,
            {"offset": 0, "complete": True, "saved": "empty.bin"},
        )
        self.assertEqual(Path(self.temp_dir.name, "empty.bin").read_bytes(), b"")

    def test_chunked_upload_enforces_chunk_size(self):
        self.app.config["UPLOAD_CHUNK_SIZE"] = 3
        upload_id = "e" * 32
        self.client.post(
            self.route("/api/uploads"),
            json={"id": upload_id, "name": "limited.bin", "size": 4},
        )

        response = self.client.post(
            self.route("/api/uploads/{}/chunk?offset=0".format(upload_id)),
            data=b"four",
            content_type="application/octet-stream",
        )
        self.assertEqual(response.status_code, 413)
        self.assertEqual(
            self.client.get(
                self.route("/api/uploads/{}/status".format(upload_id))
            ).json,
            {"offset": 0, "complete": False},
        )

    def test_upload_preserves_unicode_filename(self):
        response = self.client.post(
            self.route("/api/upload"),
            data={"files": (BytesIO(b"photo"), "عکس.jpg")},
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["saved"], ["عکس.jpg"])

    def test_non_local_clients_are_rejected(self):
        response = self.client.get(
            self.route("/api/files"), environ_overrides={"REMOTE_ADDR": "8.8.8.8"}
        )
        self.assertEqual(response.status_code, 403)

    def test_random_access_path_is_required_for_transfer_page(self):
        response = self.client.get(self.route("/"))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get("/").status_code, 404)
        self.assertEqual(len(self.app.config["ACCESS_PATH"]), 5)
        self.assertTrue(
            all(
                character in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
                for character in self.app.config["ACCESS_PATH"]
            )
        )
        self.assertIn(self.app.config["ACCESS_PATH"], response.get_data(as_text=True))

    def test_qr_contains_current_lan_address_and_random_path(self):
        captured = []

        class FakeImage:
            def save(self, output, format):
                output.write(b"png")

        with patch("app._local_ip", return_value="192.168.1.12"):
            with patch("app.qrcode.make", side_effect=lambda value: captured.append(value) or FakeImage()):
                response = self.client.get(self.route("/qr.png"))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            captured,
            [
                "http://192.168.1.12:8585/{}".format(
                    self.app.config["ACCESS_PATH"]
                )
            ],
        )

    def test_server_opens_local_page_after_binding(self):
        events = []

        class FakeServer:
            def serve_forever(self):
                events.append("serve")

        def fake_make_server(host, port, application, threaded):
            events.append(("bind", host, port, threaded))
            return FakeServer()

        def fake_open(url):
            events.append(("open", url))
            return True

        with patch("app.make_server", side_effect=fake_make_server):
            with patch("app.webbrowser.open", side_effect=fake_open):
                app_module.run_server()

        self.assertIn(("bind", "0.0.0.0", 8585, True), events)
        self.assertIn(
            (
                "open",
                "http://127.0.0.1:8585/{}/".format(app_module.app.config["ACCESS_PATH"]),
            ),
            events,
        )

    def test_server_does_not_open_browser_when_port_is_unavailable(self):
        with patch("app.make_server", side_effect=OSError("port is occupied")):
            with patch("app.webbrowser.open") as open_browser:
                with self.assertRaises(OSError):
                    app_module.run_server()

        open_browser.assert_not_called()


if __name__ == "__main__":
    unittest.main()
