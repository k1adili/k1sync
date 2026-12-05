(() => {
  const fileInput = document.getElementById("file-input");
  const dropArea = document.getElementById("drop-area");
  const sendButton = document.getElementById("send-button");
  const cancelButton = document.getElementById("cancel-button");
  const selectedFiles = document.getElementById("selected-files");
  const feedback = document.getElementById("upload-feedback");
  const progressWrap = document.getElementById("progress-wrap");
  const progressBar = document.getElementById("progress-bar");
  const progressText = document.getElementById("progress-text");
  const progressValue = document.getElementById("progress-value");
  const filesList = document.getElementById("files-list");
  const toast = document.getElementById("toast");
  const pinOverlay = document.getElementById("pin-overlay");
  const basePath = document.body.dataset.basePath;
  const apiUrl = (path) => `${basePath}${path}`;
  let chosenFiles = [];
  let activeRequest = null;
  let toastTimer;

  const formatSize = (bytes) => {
    if (bytes < 1024) return `${bytes} بایت`;
    const units = ["کیلوبایت", "مگابایت", "گیگابایت", "ترابایت"];
    let size = bytes / 1024;
    let unit = 0;
    while (size >= 1024 && unit < units.length - 1) {
      size /= 1024;
      unit += 1;
    }
    return `${size.toLocaleString("fa-IR", { maximumFractionDigits: 1 })} ${units[unit]}`;
  };

  const showToast = (message) => {
    toast.textContent = message;
    toast.classList.add("visible");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove("visible"), 2300);
  };

  const copyText = async (value) => {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(value);
      return;
    }
    const field = document.createElement("textarea");
    field.value = value;
    field.style.position = "fixed";
    field.style.opacity = "0";
    document.body.append(field);
    field.select();
    const copied = document.execCommand("copy");
    field.remove();
    if (!copied) throw new Error("کپی خودکار در این مرورگر پشتیبانی نمی‌شود.");
  };

  const updateSelection = (files) => {
    chosenFiles = Array.from(files || []);
    sendButton.disabled = chosenFiles.length === 0;
    if (!chosenFiles.length) {
      selectedFiles.hidden = true;
      selectedFiles.textContent = "";
      return;
    }
    selectedFiles.hidden = false;
    const total = chosenFiles.reduce((sum, file) => sum + file.size, 0);
    selectedFiles.textContent = `${chosenFiles.length.toLocaleString("fa-IR")} فایل انتخاب شد · ${formatSize(total)}`;
    feedback.textContent = "";
    feedback.classList.remove("error");
  };

  const loadFiles = async () => {
    const response = await fetch(apiUrl("/api/files"));
    if (response.status === 401) {
      pinOverlay.hidden = false;
      return;
    }
    if (!response.ok) throw new Error("دریافت فهرست فایل‌ها ناموفق بود.");
    const files = await response.json();
    filesList.replaceChildren();
    if (!files.length) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = "هنوز فایلی اینجا نیست.";
      filesList.append(empty);
      return;
    }
    for (const file of files) {
      const row = document.createElement("div");
      row.className = "file-row";
      const icon = document.createElement("span");
      icon.className = "file-icon";
      icon.setAttribute("aria-hidden", "true");
      icon.textContent = "▧";
      const details = document.createElement("div");
      details.className = "file-details";
      const name = document.createElement("div");
      name.className = "file-name";
      name.textContent = file.name;
      name.title = file.name;
      const size = document.createElement("div");
      size.className = "file-size";
      size.textContent = formatSize(file.size);
      details.append(name, size);
      const actions = document.createElement("div");
      actions.className = "file-actions";
      const download = document.createElement("a");
      download.className = "file-action download";
      download.href = file.url;
      download.textContent = "دریافت";
      const share = document.createElement("button");
      share.className = "file-action";
      share.type = "button";
      share.textContent = "اشتراک";
      share.addEventListener("click", async () => {
        try {
          await copyText(new URL(file.url, location.href).href);
          showToast("پیوند دریافت کپی شد.");
        } catch (error) {
          showToast(error.message);
        }
      });
      actions.append(download, share);
      row.append(icon, details, actions);
      filesList.append(row);
    }
  };

  fileInput.addEventListener("change", () => updateSelection(fileInput.files));
  for (const eventName of ["dragenter", "dragover"]) {
    dropArea.addEventListener(eventName, (event) => {
      event.preventDefault();
      dropArea.classList.add("drag-over");
    });
  }
  for (const eventName of ["dragleave", "drop"]) {
    dropArea.addEventListener(eventName, (event) => {
      event.preventDefault();
      dropArea.classList.remove("drag-over");
    });
  }
  dropArea.addEventListener("drop", (event) => updateSelection(event.dataTransfer.files));

  sendButton.addEventListener("click", () => {
    if (!chosenFiles.length || activeRequest) return;
    const formData = new FormData();
    for (const file of chosenFiles) formData.append("files", file, file.name);
    activeRequest = new XMLHttpRequest();
    progressWrap.hidden = false;
    cancelButton.hidden = false;
    sendButton.disabled = true;
    feedback.textContent = "";
    activeRequest.upload.addEventListener("progress", (event) => {
      if (!event.lengthComputable) return;
      const percent = Math.round((event.loaded / event.total) * 100);
      progressBar.value = percent;
      progressValue.textContent = `${percent.toLocaleString("fa-IR")}٪`;
      if (percent === 100) progressText.textContent = "در حال ذخیره‌سازی روی کامپیوتر...";
    });
    activeRequest.addEventListener("load", async () => {
      const request = activeRequest;
      activeRequest = null;
      cancelButton.hidden = true;
      if (request.status >= 200 && request.status < 300) {
        const result = JSON.parse(request.responseText);
        feedback.textContent = `${result.saved.length.toLocaleString("fa-IR")} فایل با موفقیت ذخیره شد.`;
        feedback.classList.remove("error");
        fileInput.value = "";
        updateSelection([]);
        await loadFiles();
      } else {
        let message = "ارسال فایل‌ها ناموفق بود.";
        try { message = JSON.parse(request.responseText).error || message; } catch (_) { /* Keep the fallback message. */ }
        feedback.textContent = message;
        feedback.classList.add("error");
        sendButton.disabled = chosenFiles.length === 0;
      }
      progressText.textContent = "انتقال پایان یافت";
    });
    activeRequest.addEventListener("error", () => {
      activeRequest = null;
      cancelButton.hidden = true;
      sendButton.disabled = chosenFiles.length === 0;
      feedback.textContent = "ارتباط با کامپیوتر قطع شد.";
      feedback.classList.add("error");
    });
    activeRequest.addEventListener("abort", () => {
      activeRequest = null;
      cancelButton.hidden = true;
      sendButton.disabled = chosenFiles.length === 0;
      feedback.textContent = "ارسال لغو شد.";
      feedback.classList.add("error");
    });
    activeRequest.open("POST", apiUrl("/api/upload"));
    activeRequest.send(formData);
  });

  cancelButton.addEventListener("click", () => {
    if (activeRequest) activeRequest.abort();
  });
  document.getElementById("refresh-files").addEventListener("click", () => {
    loadFiles().catch((error) => showToast(error.message));
  });
  document.getElementById("copy-address").addEventListener("click", async () => {
    try {
      await copyText(document.body.dataset.localUrl);
      showToast("آدرس اتصال کپی شد.");
    } catch (error) {
      showToast(error.message);
    }
  });
  document.getElementById("pin-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const pinFeedback = document.getElementById("pin-feedback");
    const response = await fetch(apiUrl("/api/unlock"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pin: document.getElementById("pin-input").value }),
    });
    if (!response.ok) {
      pinFeedback.textContent = "کد دسترسی نادرست است.";
      pinFeedback.classList.add("error");
      return;
    }
    pinOverlay.hidden = true;
    await loadFiles();
  });

  if (document.body.dataset.pinRequired === "true") pinOverlay.hidden = false;
  loadFiles().catch((error) => showToast(error.message));
})();
