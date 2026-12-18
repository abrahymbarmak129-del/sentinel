(function () {
  "use strict";

  var BOOT = window.__THERTIX__ || { token: "", lang: "en", version: "" };
  var LANG = BOOT.lang === "ar" ? "ar" : "en";
  var VIEW = "overview";
  var CACHE = { state: null, events: [], rules: [], settings: null, quarantine: [], scan: null, ransom: null };

  var I18N = {
    en: {
      brand_sub: "Endpoint Agent",
      nav_overview: "Overview", nav_events: "Events", nav_quarantine: "Quarantine",
      nav_rules: "Detection rules", nav_settings: "Settings",
      status_running: "Protecting this PC", status_stopped: "Agent stopped", status_starting: "Starting",
      stat_events: "Events in 24h", stat_events_hint: "All severities",
      stat_critical: "Critical / High", stat_critical_hint: "Needs a look",
      stat_quarantined: "Quarantined", stat_quarantined_hint: "Moved, never deleted",
      stat_pending: "Waiting to sync", stat_pending_hint: "Queued while offline",
      severity_title: "Last 24 hours by severity", health_title: "What the agent is watching",
      recent_title: "Recent detections", see_all: "See all",
      search_events: "Search events", all_severities: "All severities", scan_now: "Scan now",
      col_time: "Time", col_severity: "Severity", col_rule: "Rule", col_subject: "Subject",
      col_detail: "Detail", col_original: "Original path", col_size: "Size", col_sha: "SHA-256",
      no_events: "No events yet. The agent is watching.",
      no_quar: "Nothing in quarantine.",
      quar_note_title: "Files are moved, never deleted.",
      quar_note_body: "Restore puts the file back at its original path. Quarantine folder:",
      rules_lead: "Every rule can be switched off or have its severity changed. Changes apply on the next scan.",
      set_platform: "Thertix platform",
      set_platform_hint: "The Supabase project the agent reports to. The publishable key is the public client key; the signed in account authorises the writes.",
      set_base_url: "Platform URL", set_table: "Events table", set_device: "Device name",
      set_pubkey: "Publishable key",
      set_pubkey_hint: "Public client key, safe to ship with the app. It is not the secret service key.",
      signin_title: "Sign in to Thertix", signin_email: "Email", signin_password: "Password",
      signin_do: "Sign in", signin_out: "Sign out",
      signin_hint: "Use the account you already have. The password opens a session and is not stored; only the refresh token stays on this PC, encrypted for your Windows user.",
      signed_in_as: "Signed in as", not_signed_in: "Not signed in", signin_ok: "Signed in", signed_out: "Signed out",
      test_conn: "Test connection", sync_now: "Sync now",
      set_agent: "Agent", set_scan: "Process scan every (seconds)",
      set_fscan: "File scan every (seconds)", set_qsev: "Quarantine from severity",
      set_nsev: "Warn from severity", set_notify: "Show desktop warnings",
      set_rep: "Hash reputation (optional)",
      set_rep_hint: "Looks up the SHA-256 of downloaded files in a free public source, once per file, then caches the answer locally.",
      set_rep_on: "Enable reputation lookup", set_rep_env: "API key environment variable", set_rep_ttl: "Cache hours",
      save: "Save settings", saved: "Saved", restore: "Restore", ack: "Acknowledge",
      health_process_scan: "Processes", health_file_scan: "Files", health_network_scan: "Network", health_autorun_scan: "Startup entries",
      ok: "ok", error: "error", idle: "idle", never: "not yet",
      token_set: "token configured", token_missing: "no token yet",
      sync_ok: "Synced", sync_pending: "Offline, queued", sync_never: "Not connected",
      folders: "Watched folders", ack_done: "Acknowledged", restored_to: "Restored to",
      confirm_restore: "Restore this file to its original path?",
      nav_devices: "Devices & scan",
      nav_ransom: "Ransomware guard",
      ran_note_title: "Behaviour, not a driver.",
      ran_note_body: "Mass changes in a watched folder are treated as encryption while it runs: the writer is stopped and the files it touched are saved before the change. A fast encryptor can still touch files inside one poll interval.",
      ran_files: "Files guarded", ran_copies_hint: "pre-change copies",
      ran_last: "Last burst", ran_recoverable: "Recoverable now",
      ran_recoverable_hint: "saved copies waiting", ran_action: "Action on a burst",
      ran_burst_title: "What the guard caught",
      ran_resume: "Resume the stopped process", ran_restore_all: "Restore every saved file",
      ran_recovery_title: "Saved files", ran_burst_col: "Burst",
      ran_empty: "Nothing has been saved yet. The guard keeps a copy of each watched file as it was before it changed.",
      ran_no_burst: "No burst detected yet. The guard is counting changes in the watched folders.",
      ran_trigger: "Trigger", ran_suspect: "Writer", ran_result: "Action",
      ran_recovered: "files saved", ran_none: "none", ran_restored: "restored",
      ran_restore: "Restore", ran_restore_done: "Restored", ran_no_process: "no process was blamed",
      set_ransom_on: "Watch the folders for ransomware behaviour",
      set_ransom_action: "When a burst is detected",
      dev_engines_title: "What is doing the scanning",
      dev_scan_title: "Scan a file or a folder now",
      dev_scan_hint: "Paste a path, or the letter of a drive. A single file you point at is moved to quarantine if it is malicious. A folder scan only reports unless you tick 'block'.",
      dev_scan_ph: "C:\\Users\\me\\Downloads\\invoice.pdf.exe",
      dev_scan_go: "Scan",
      dev_use_defender: "Also ask Windows Defender",
      dev_block_found: "Block what a folder scan finds",
      dev_usb_title: "Removable drives",
      dev_drive: "Drive", dev_label: "Label", dev_verdict: "Verdict", dev_files: "Files",
      dev_scanned_at: "Scanned", dev_rescan: "Scan now",
      dev_usb_empty: "No removable drive has been seen yet. Plug one in: it is scanned and blocked before you can open anything on it.",
      dev_recent_title: "Recent scans",
      dev_verdict_allowed: "allowed", dev_verdict_suspicious: "suspicious",
      dev_verdict_blocked: "blocked", dev_verdict_unscanned: "not scanned",
      dev_scanning: "scanning...", dev_blocked_n: "blocked",
      dev_clean: "clean", dev_no_recent: "Nothing scanned yet.",
      dev_layers: "layers", dev_score: "score", dev_files_scanned: "files scanned",
      set_ingest: "Dashboard reporting",
      set_ingest_hint: "Where findings are sent so they appear next to the WAF events. Use the same ingest URL and key the gateway uses (functions/v1/ingest + the service key). Without them the client still protects this PC, it just does not report.",
      set_ingest_url: "Ingest URL", set_ingest_key: "Ingest key",
      set_ingest_key_hint: "Write-only: the page can set it and never reads it back.",
      set_ingest_test: "Test dashboard", set_ingest_now: "Send now",
      set_usb: "USB drives and content scanning",
      set_usb_on: "Watch for removable drives",
      set_usb_block: "Block malicious files found on a drive",
      set_usb_suspicious: "Also block suspicious files",
      set_scanner_defender: "Use Windows Defender as an extra engine",
      set_scanner_auto: "Scan the content of new files in the watched folders",
      page_titles: { overview: "Overview", events: "Events", devices: "Devices & scan", ransomware: "Ransomware guard", quarantine: "Quarantine", rules: "Detection rules", settings: "Settings" },
      subs: {
        overview: "Everything the endpoint agent has seen on this machine.",
        events: "Every detection, newest first.",
        devices: "Scan a file or a folder, and see what each removable drive carried.",
        ransomware: "Mass changes in your folders, stopped while they happen, with the files saved.",
        quarantine: "High severity files the agent moved out of harm's way.",
        rules: "What counts as suspicious, and how loud it is.",
        settings: "Connection to your Thertix platform, scan timing and language."
      }
    },
    ar: {
      brand_sub: "وكيل الحماية",
      nav_overview: "نظرة عامة", nav_events: "الأحداث", nav_quarantine: "الحجر",
      nav_rules: "قواعد الكشف", nav_settings: "الإعدادات",
      status_running: "يحمي هذا الجهاز", status_stopped: "الوكيل متوقف", status_starting: "جارٍ البدء",
      stat_events: "أحداث آخر ٢٤ ساعة", stat_events_hint: "كل المستويات",
      stat_critical: "حرج / عالٍ", stat_critical_hint: "يحتاج مراجعة",
      stat_quarantined: "في الحجر", stat_quarantined_hint: "نُقل ولم يُحذف",
      stat_pending: "بانتظار المزامنة", stat_pending_hint: "محفوظ دون اتصال",
      severity_title: "آخر ٢٤ ساعة حسب الخطورة", health_title: "ما يراقبه الوكيل",
      recent_title: "أحدث الكشوفات", see_all: "عرض الكل",
      search_events: "ابحث في الأحداث", all_severities: "كل المستويات", scan_now: "افحص الآن",
      col_time: "الوقت", col_severity: "الخطورة", col_rule: "القاعدة", col_subject: "الموضوع",
      col_detail: "التفاصيل", col_original: "المسار الأصلي", col_size: "الحجم", col_sha: "بصمة SHA-256",
      no_events: "لا توجد أحداث بعد. الوكيل يراقب.",
      no_quar: "لا شيء في الحجر.",
      quar_note_title: "الملفات تُنقل ولا تُحذف أبداً.",
      quar_note_body: "الاستعادة تعيد الملف إلى مساره الأصلي. مجلد الحجر:",
      rules_lead: "يمكن تعطيل أي قاعدة أو تغيير مستوى خطورتها. تُطبق التغييرات في الفحص التالي.",
      set_platform: "منصة Thertix",
      set_platform_hint: "مشروع Supabase الذي يرسل إليه الوكيل. المفتاح العام هو مفتاح العميل، والحساب المسجّل هو من يصرّح بالكتابة.",
      set_base_url: "رابط المنصة", set_table: "جدول الأحداث", set_device: "اسم الجهاز",
      set_pubkey: "المفتاح العام (publishable)",
      set_pubkey_hint: "مفتاح عميل عام، يمكن شحنه مع التطبيق. وهو ليس مفتاح الخدمة السري.",
      signin_title: "تسجيل الدخول إلى Thertix", signin_email: "البريد الإلكتروني", signin_password: "كلمة المرور",
      signin_do: "تسجيل الدخول", signin_out: "تسجيل الخروج",
      signin_hint: "استخدم الحساب الموجود لديك. كلمة المرور تفتح جلسة فقط ولا تُحفظ؛ يبقى رمز التحديث على هذا الجهاز مشفّراً لحساب ويندوز الخاص بك.",
      signed_in_as: "مسجّل الدخول باسم", not_signed_in: "غير مسجّل الدخول", signin_ok: "تم تسجيل الدخول", signed_out: "تم تسجيل الخروج",
      test_conn: "اختبر الاتصال", sync_now: "زامن الآن",
      set_agent: "الوكيل", set_scan: "فحص العمليات كل (ثانية)",
      set_fscan: "فحص الملفات كل (ثانية)", set_qsev: "الحجر بدءاً من الخطورة",
      set_nsev: "التنبيه بدءاً من الخطورة", set_notify: "إظهار تنبيهات سطح المكتب",
      set_rep: "فحص سمعة البصمة (اختياري)",
      set_rep_hint: "يبحث عن بصمة SHA-256 للملفات المنزّلة في مصدر عام مجاني، مرة واحدة لكل ملف، ثم يخزّن النتيجة محلياً.",
      set_rep_on: "تمكين فحص السمعة", set_rep_env: "متغير بيئة مفتاح الواجهة", set_rep_ttl: "ساعات التخزين المؤقت",
      save: "حفظ الإعدادات", saved: "تم الحفظ", restore: "استعادة", ack: "تأكيد",
      health_process_scan: "العمليات", health_file_scan: "الملفات", health_network_scan: "الشبكة", health_autorun_scan: "مداخل بدء التشغيل",
      ok: "سليم", error: "خطأ", idle: "خامل", never: "لم يبدأ",
      token_set: "الرمز مهيّأ", token_missing: "لا يوجد رمز بعد",
      sync_ok: "تمت المزامنة", sync_pending: "دون اتصال، في الانتظار", sync_never: "غير متصل",
      folders: "المجلدات المراقبة", ack_done: "تم التأكيد", restored_to: "تمت الاستعادة إلى",
      confirm_restore: "استعادة هذا الملف إلى مساره الأصلي؟",
      nav_devices: "الأجهزة والفحص",
      nav_ransom: "حماية الفدية",
      ran_note_title: "سلوك، مش درايفر.",
      ran_note_body: "التغيير الجماعي في مجلد مراقب بيتعامل معاه كأنه تشفير شغال: العملية المسؤولة بتتوقف، والملفات اللي لمستها بتتحفظ قبل التغيير. مشفّر سريع ممكن يلمس ملفات في نافذة الفحص الواحدة.",
      ran_files: "ملفات تحت الحماية", ran_copies_hint: "نسخ قبل التغيير",
      ran_last: "آخر هجمة", ran_recoverable: "قابل للاستعادة الآن",
      ran_recoverable_hint: "نسخ محفوظة في الانتظار", ran_action: "الإجراء عند الهجمة",
      ran_burst_title: "اللي الحماية رصدته",
      ran_resume: "تشغيل العملية الموقوفة", ran_restore_all: "استعادة كل الملفات المحفوظة",
      ran_recovery_title: "الملفات المحفوظة", ran_burst_col: "الهجمة",
      ran_empty: "لم يُحفظ شيء بعد. الحماية بتحتفظ بنسخة من كل ملف مراقب زي ما كان قبل ما يتغير.",
      ran_no_burst: "لم تُرصد هجمة بعد. الحماية بتعدّ التغييرات في المجلدات المراقبة.",
      ran_trigger: "السبب", ran_suspect: "العملية", ran_result: "الإجراء",
      ran_recovered: "ملف محفوظ", ran_none: "لا شيء", ran_restored: "تمت الاستعادة",
      ran_restore: "استعادة", ran_restore_done: "تمت", ran_no_process: "لم تُحدد عملية",
      set_ransom_on: "مراقبة المجلدات لسلوك الفدية",
      set_ransom_action: "الإجراء عند رصد هجمة",
      dev_engines_title: "ما الذي يفحص فعلاً",
      dev_scan_title: "افحص ملفاً أو مجلداً الآن",
      dev_scan_hint: "الصق مساراً أو حرف الفلاشة. الملف الواحد لو خبيث بيتنقل للحجر فوراً. فحص مجلد بيبلّغ بس إلا لو علّمت على «امنع».",
      dev_scan_ph: "C:\\Users\\me\\Downloads\\invoice.pdf.exe",
      dev_scan_go: "افحص",
      dev_use_defender: "اسأل ويندوز ديفندر أيضاً",
      dev_block_found: "امنع ما يجده فحص المجلد",
      dev_usb_title: "الفلاشات والأقراص",
      dev_drive: "القرص", dev_label: "الاسم", dev_verdict: "الحكم", dev_files: "الملفات",
      dev_scanned_at: "وقت الفحص", dev_rescan: "افحص الآن",
      dev_usb_empty: "لم تُرصد أي فلاشة بعد. وصّل واحدة: تُفحص ويُمنع محتواها الخبيث قبل أن تفتح شيئاً عليها.",
      dev_recent_title: "أحدث الفحوصات",
      dev_verdict_allowed: "مسموح", dev_verdict_suspicious: "مريب",
      dev_verdict_blocked: "محظور", dev_verdict_unscanned: "لم تُفحص",
      dev_scanning: "جارٍ الفحص...", dev_blocked_n: "محظور",
      dev_clean: "سليم", dev_no_recent: "لم يُفحص شيء بعد.",
      dev_layers: "الطبقات", dev_score: "الدرجة", dev_files_scanned: "ملفات مفحوصة",
      set_ingest: "الإبلاغ للداشبورد",
      set_ingest_hint: "إلى أين تُرسل النتائج لتظهر بجانب أحداث الـWAF. استخدم نفس رابط الـingest والمفتاح الذي تستخدمه البوابة (functions/v1/ingest + مفتاح الخدمة). من دونهما العميل يحمي الجهاز لكنه لا يبلّغ.",
      set_ingest_url: "رابط الـingest", set_ingest_key: "مفتاح الـingest",
      set_ingest_key_hint: "للكتابة فقط: الصفحة تضبطه ولا تقرأه مرة أخرى.",
      set_ingest_test: "اختبر الداشبورد", set_ingest_now: "أرسل الآن",
      set_usb: "الفلاشات وفحص المحتوى",
      set_usb_on: "مراقبة الأقراص القابلة للإزالة",
      set_usb_block: "منع الملفات الخبيثة الموجودة على القرص",
      set_usb_suspicious: "منع الملفات المريبة أيضاً",
      set_scanner_defender: "استخدام ويندوز ديفندر كمحرك إضافي",
      set_scanner_auto: "فحص محتوى الملفات الجديدة في المجلدات المراقبة",
      page_titles: { overview: "نظرة عامة", events: "الأحداث", devices: "الأجهزة والفحص", ransomware: "حماية الفدية", quarantine: "الحجر", rules: "قواعد الكشف", settings: "الإعدادات" },
      subs: {
        overview: "كل ما رصده وكيل الحماية على هذا الجهاز.",
        events: "كل الكشوفات، الأحدث أولاً.",
        devices: "افحص ملفاً أو مجلداً، وشاهد ما حملته كل فلاشة.",
        ransomware: "التغيير الجماعي في مجلداتك بيتوقف وهو شغال، والملفات بتتحفظ.",
        quarantine: "ملفات عالية الخطورة نقلها الوكيل بعيداً عن الخطر.",
        rules: "ما يُعد مشكوهاً، وما مستوى التنبيه لكل قاعدة.",
        settings: "الاتصال بمنصة Thertix وتوقيت الفحص واللغة."
      }
    }
  };

  function titleOf(e) {
    return LANG === "ar" ? (e.title_ar || e.title_en || e.rule_id) : (e.title_en || e.rule_id);
  }

  function healthLine(key, h) {
    var n = Number(h.count || 0);
    var units = {
      process_scan: ["processes", "عملية"],
      file_scan: ["files", "ملف"],
      network_scan: ["connections", "اتصال"],
      autorun_scan: ["startup entries", "مدخل بدء"]
    };
    var unit = (units[key] || ["", ""])[LANG === "ar" ? 1 : 0];
    if (h.ok === false) return h.message || "";
    if (n === 0 && h.ok === null) return t("never");
    return n + " " + unit;
  }

  function t(key) {
    var pack = I18N[LANG] || I18N.en;
    if (Object.prototype.hasOwnProperty.call(pack, key)) return pack[key];
    return (I18N.en[key] !== undefined ? I18N.en[key] : key);
  }

  function el(id) { return document.getElementById(id); }

  function esc(value) {
    return String(value === null || value === undefined ? "" : value)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function fmtTime(ts) {
    if (!ts) return "-";
    var d = new Date(ts * 1000);
    var pad = function (n) { return n < 10 ? "0" + n : "" + n; };
    return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) + " " + pad(d.getHours()) + ":" + pad(d.getMinutes());
  }

  function fmtSize(bytes) {
    var b = Number(bytes || 0);
    if (b < 1024) return b + " B";
    if (b < 1024 * 1024) return (b / 1024).toFixed(1) + " KB";
    return (b / (1024 * 1024)).toFixed(1) + " MB";
  }

  function api(path, body) {
    var opts = { headers: { "X-Thertix-Token": BOOT.token } };
    if (body !== undefined) {
      opts.method = "POST";
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    return fetch(path, opts).then(function (r) {
      return r.json().then(function (data) {
        if (!r.ok) throw new Error((data && data.error) || ("HTTP " + r.status));
        return data;
      });
    });
  }

  function toast(message, ok) {
    var box = el("toasts");
    var node = document.createElement("div");
    node.className = "toast" + (ok ? " ok" : "");
    node.textContent = message;
    box.appendChild(node);
    setTimeout(function () { node.remove(); }, 4200);
  }

  function applyLanguage() {
    document.documentElement.lang = LANG;
    document.documentElement.dir = LANG === "ar" ? "rtl" : "ltr";
    Array.prototype.forEach.call(document.querySelectorAll("[data-i18n]"), function (node) {
      var value = t(node.getAttribute("data-i18n"));
      if (typeof value === "string") node.textContent = value;
    });
    Array.prototype.forEach.call(document.querySelectorAll("[data-i18n-ph]"), function (node) {
      node.setAttribute("placeholder", t(node.getAttribute("data-i18n-ph")));
    });
    Array.prototype.forEach.call(document.querySelectorAll(".lang-btn"), function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-lang") === LANG);
    });
    el("page-title").textContent = (t("page_titles") || {})[VIEW] || VIEW;
    el("page-sub").textContent = (t("subs") || {})[VIEW] || "";
    if (CACHE.state) renderAll();
  }

  function setView(view) {
    VIEW = view;
    Array.prototype.forEach.call(document.querySelectorAll(".view"), function (node) {
      node.classList.toggle("active", node.id === "view-" + view);
    });
    Array.prototype.forEach.call(document.querySelectorAll(".nav-item"), function (node) {
      node.classList.toggle("active", node.getAttribute("data-view") === view);
    });
    el("page-title").textContent = (t("page_titles") || {})[view] || view;
    el("page-sub").textContent = (t("subs") || {})[view] || "";
    if (view === "settings") loadSettings();
    if (view === "devices") loadScan();
    if (view === "ransomware") loadRansom();
    if (view === "rules") loadRules();
    if (view === "quarantine") loadQuarantine();
    if (view === "events") loadEvents();
  }

  function renderAll() {
    renderState();
    renderEvents();
    renderQuarantine();
    renderRules();
    renderDevices();
    renderRansom();
  }

  // ------------------------------------------------------ devices and scans
  function loadScan() {
    return api("/api/scan").then(function (data) { CACHE.scan = data; renderDevices(); });
  }

  function verdictClass(verdict) {
    if (verdict === "malicious" || verdict === "blocked") return "sev critical";
    if (verdict === "suspicious") return "sev medium";
    if (verdict === "allowed" || verdict === "clean") return "sev low";
    return "sev info";
  }

  function renderDevices() {
    var scan = CACHE.scan;
    if (!scan) return;
    var sc = scan.scanner || {};
    var usb = scan.usb || {};
    var rep = scan.report || {};
    var engines = ["hash", "content", "structure", "archive"];
    if (sc.defender_available) engines.push("Windows Defender");
    var bits = [
      t("dev_layers") + ": " + engines.join(", "),
      sc.signatures + " signature(s)",
      (sc.rules || 0) + " content rule(s)",
      "USB " + (usb.watching ? t("ok") : t("idle")),
      t("set_ingest") + ": " + (rep.enabled ? t("ok") : t("token_missing"))
    ];
    el("scan-engines").textContent = bits.join("  •  ");

    var drives = usb.drives || [];
    var tbody = el("usb-table").querySelector("tbody");
    tbody.innerHTML = drives.map(function (d) {
      var verdict = d.state === "scanning" ? "scanning" : (d.verdict || "unscanned");
      var label = verdict === "scanning" ? t("dev_scanning")
        : (t("dev_verdict_" + verdict) || verdict);
      var files = (d.files_scanned || 0) + "/" + (d.files_seen || 0);
      if (d.blocked && d.blocked.length) files += " • " + d.blocked.length + " " + t("dev_blocked_n");
      return "<tr>" +
        '<td class="mono">' + esc(d.root || "") + "</td>" +
        "<td>" + esc(d.label || "—") + "</td>" +
        '<td><span class="' + verdictClass(verdict === "scanning" ? "suspicious" : verdict) + '">' + esc(label) + "</span></td>" +
        '<td class="mono">' + esc(files) + "</td>" +
        '<td class="mono">' + esc(d.scanned_at ? fmtTime(d.scanned_at) : "—") + "</td>" +
        '<td><button class="btn small" data-usb-scan="' + esc(d.root || "") + '">' + esc(t("dev_rescan")) + "</button></td>" +
        "</tr>";
    }).join("");
    el("usb-empty").classList.toggle("hide", drives.length > 0);

    var recent = scan.recent || [];
    el("scan-recent").innerHTML = recent.length ? recent.map(function (r) {
      var verdict = r.verdict || "clean";
      var detail = r.kind === "folder"
        ? (r.files_scanned || 0) + " " + t("dev_files_scanned") + " • " + (r.malicious || 0) + " malicious"
        : ((r.findings || []).join(", ") || t("dev_clean"));
      var recentLabel = t("dev_verdict_" + verdict) || verdict;
      return '<div class="event-row">' +
        '<span class="' + verdictClass(verdict) + '">' + esc(recentLabel) + "</span>" +
        '<span class="mono grow">' + esc(r.target || "") + "</span>" +
        '<span class="mono muted">' + esc(detail) + "</span>" +
        '<span class="mono muted">' + esc(fmtTime(r.ts)) + "</span>" +
        "</div>";
    }).join("") : '<div class="empty">' + esc(t("dev_no_recent")) + "</div>";
  }

  // ------------------------------------------------------- ransomware guard
  function loadRansom() {
    return api("/api/ransomware").then(function (data) { CACHE.ransom = data; renderRansom(); });
  }

  function renderRansom() {
    var data = CACHE.ransom;
    if (!data) return;
    var g = data.guard || {};
    var burst = g.last_burst || null;
    el("ran-folders").textContent = (g.folders || []).join("   •   ");
    el("ran-files").textContent = g.files_tracked || 0;
    el("ran-copies").textContent = (g.shadow_copies || 0) + " " + t("ran_copies_hint");
    el("ran-last").textContent = burst
      ? ((burst.renamed || 0) + (burst.modified || 0) + (burst.deleted || 0)) : "-";
    el("ran-last-when").textContent = burst ? fmtTime(burst.fired_at) : t("ran_no_burst");
    el("ran-recoverable").textContent = g.recovery_pending || 0;
    el("ran-action").textContent = g.action || "-";
    el("ran-window").textContent = (g.rename_threshold || 0) + " changes / " + (g.window_seconds || 0) + "s";

    if (!burst) {
      el("ran-burst").innerHTML = '<div class="empty">' + esc(t("ran_no_burst")) + "</div>";
    } else {
      var suspect = burst.suspect || {};
      var who = suspect.pid
        ? ("pid " + suspect.pid + " " + (suspect.name || "") + " - " + fmtSize(suspect.written_bytes || 0))
        : t("ran_no_process");
      el("ran-burst").innerHTML =
        '<div class="ran-line"><span class="muted">' + esc(t("ran_trigger")) + "</span><span>" + esc(burst.trigger || "") + "</span></div>" +
        '<div class="ran-line"><span class="muted">' + esc(t("ran_suspect")) + '</span><span class="mono">' + esc(who) + "</span></div>" +
        '<div class="ran-line"><span class="muted">' + esc(t("ran_result")) + '</span><span class="' +
          verdictClass(burst.action === "blocked" ? "malicious" : "suspicious") + '">' + esc(burst.action || "") + "</span></div>" +
        '<div class="ran-line"><span class="muted">' + esc(t("ran_recovered")) + '</span><span>' + (burst.recovered_files || 0) + "</span></div>" +
        '<div class="ran-line"><span class="muted">' + esc(burst.action_detail || "") + "</span></div>";
    }

    var rows = data.recovery || [];
    var tbody = el("ran-table").querySelector("tbody");
    tbody.innerHTML = rows.map(function (r) {
      var done = !!r.restored_at;
      return "<tr>" +
        '<td class="mono">' + esc(fmtTime(r.created_at)) + "</td>" +
        '<td class="mono">' + esc(r.burst_id || "") + "</td>" +
        '<td class="mono">' + esc(r.original_path || "") + "</td>" +
        "<td>" + esc(fmtSize(r.size)) + "</td>" +
        "<td>" + (done
          ? '<span class="mono">' + esc(t("ran_restored")) + "</span>"
          : '<button class="btn small" data-ran-restore="' + esc(r.id) + '">' + esc(t("ran_restore")) + "</button>") +
        "</td></tr>";
    }).join("");
    el("ran-empty").classList.toggle("hide", rows.length > 0);
    el("nav-ransom-badge").textContent = g.recovery_pending || "";
    el("nav-ransom-badge").classList.toggle("show", (g.recovery_pending || 0) > 0);
  }

  function restoreSaved(ids) {
    var out = el("ran-result");
    out.textContent = "...";
    api("/api/ransomware/restore", ids ? { ids: ids } : {}).then(function (data) {
      var result = data.result || {};
      var count = (result.restored || []).length;
      out.className = "result ok";
      out.textContent = count + " " + t("ran_restored");
      return Promise.all([loadRansom(), loadState(), loadQuarantine(), loadEvents()]);
    }).catch(function (err) { out.className = "result bad"; out.textContent = err.message; });
  }

  function runScan() {
    var path = el("scan-path").value.trim();
    if (!path) { toast(t("dev_scan_hint")); return; }
    var button = el("btn-scan-path");
    button.disabled = true;
    el("scan-result").textContent = t("dev_scanning");
    api("/api/scan", { path: path, defender: el("scan-defender").checked, block: el("scan-block").checked })
      .then(function (data) {
        if (!data.ok) { el("scan-result").textContent = data.error || "error"; return; }
        if (data.kind === "file") {
          var r = data.result;
          el("scan-result").textContent = r.path + " - " + r.verdict.toUpperCase() +
            " (" + t("dev_score") + " " + r.score + ", " + (r.layers || []).join(", ") + ")\n" +
            (r.findings || []).map(function (f) {
              return "  - " + f.id + " [" + f.layer + "] " + (LANG === "ar" ? f.title_ar : f.title_en);
            }).join("\n");
        } else {
          var s = data.summary;
          el("scan-result").textContent = s.root + " - " + s.files_scanned + " " + t("dev_files_scanned") +
            ", " + s.malicious.length + " malicious, " + s.suspicious.length + " suspicious" +
            (s.stopped_early ? " (" + s.stopped_early + ")" : "");
        }
        return Promise.all([loadScan(), loadState(), loadEvents(), loadQuarantine()]);
      })
      .catch(function (err) { el("scan-result").textContent = err.message; })
      .then(function () { button.disabled = false; });
  }

  function renderState() {
    var s = CACHE.state;
    if (!s) return;
    var counts = s.counts || {};
    var by = counts.by_severity_24h || {};
    var total = Object.keys(by).reduce(function (sum, key) { return sum + Number(by[key] || 0); }, 0);
    var critical = Number(by.critical || 0) + Number(by.high || 0);
    el("stat-events").textContent = total;
    el("stat-critical").textContent = critical;
    el("stat-quarantined").textContent = counts.quarantined_active || 0;
    el("stat-pending").textContent = counts.unsynced || 0;

    var badgeEvents = el("nav-event-badge");
    badgeEvents.textContent = critical;
    badgeEvents.classList.toggle("show", critical > 0);
    var badgeQuar = el("nav-quar-badge");
    badgeQuar.textContent = counts.quarantined_active || 0;
    badgeQuar.classList.toggle("show", (counts.quarantined_active || 0) > 0);

    var pill = el("status-pill");
    var running = s.agent && s.agent.running;
    pill.classList.toggle("off", !running);
    pill.querySelector("span:last-child").textContent = running ? t("status_running") : t("status_stopped");

    var sync = el("sync-chip");
    var syncState = (s.agent && s.agent.sync) || {};
    var auth = s.auth || {};
    sync.className = "sync-chip" + (syncState.ok === true ? " ok" : (syncState.ok === false ? " bad" : ""));
    var text = syncState.message || t("sync_never");
    if (!auth.signed_in) text = t("not_signed_in");
    el("sync-text").textContent = text.length > 46 ? text.slice(0, 46) + "..." : text;
    sync.title = text;

    el("version").textContent = "v" + s.app.version + (s.platform.device_name ? " - " + s.platform.device_name : "");

    var order = ["critical", "high", "medium", "low", "info"];
    var colors = { critical: "#f43f5e", high: "#fb7185", medium: "#f59e0b", low: "#60a5fa", info: "#94a3b8" };
    var max = 1;
    order.forEach(function (sev) { max = Math.max(max, Number(by[sev] || 0)); });
    el("sev-bars").innerHTML = order.map(function (sev) {
      var n = Number(by[sev] || 0);
      var pct = Math.round((n / max) * 100);
      return '<div class="sev-row"><span class="sev ' + sev + '">' + sev + '</span>' +
        '<span class="sev-track"><span class="sev-fill" style="width:' + pct + '%;background:' + colors[sev] + '"></span></span>' +
        '<span class="sev-count">' + n + '</span></div>';
    }).join("");

    var health = (s.agent && s.agent.health) || {};
    var keys = ["process_scan", "file_scan", "network_scan", "autorun_scan"];
    el("health").innerHTML = keys.map(function (key) {
      var h = health[key] || {};
      var led = h.ok === true ? "led" : (h.ok === false ? "led bad" : "led idle");
      var state = h.ok === true ? t("ok") : (h.ok === false ? t("error") : t("idle"));
      return '<div class="health-item"><div class="health-name">' + esc(t("health_" + key)) + '</div>' +
        '<div class="health-state"><span class="' + led + '"></span>' + esc(state) + '</div>' +
        '<div class="health-msg" title="' + esc(h.message || "") + '">' + esc(healthLine(key, h)) + '</div></div>';
    }).join("");

    el("quar-dir").textContent = s.quarantine_dir || "";
    if (CACHE.settings) fillSettingsForm();
  }

  function renderEvents() {
    var rows = CACHE.events || [];
    var recent = el("recent-events");
    recent.innerHTML = rows.slice(0, 6).map(function (e) {
      return '<div class="event-row"><span class="mono">' + esc(fmtTime(e.ts)) + '</span>' +
        '<span class="sev ' + esc(e.severity) + '">' + esc(e.severity) + '</span>' +
        '<div><div class="event-title">' + esc(e.title || e.rule_id) + '</div>' +
        '<div class="event-detail">' + esc(e.subject || "") + '</div></div>' +
        '<span class="mono">' + esc(e.rule_id) + '</span></div>';
    }).join("") || '<div class="empty">' + esc(t("no_events")) + '</div>';

    var tbody = el("events-table").querySelector("tbody");
    tbody.innerHTML = rows.map(function (e) {
      return "<tr>" +
        '<td class="mono">' + esc(fmtTime(e.ts)) + "</td>" +
        '<td><span class="sev ' + esc(e.severity) + '">' + esc(e.severity) + "</span></td>" +
        "<td>" + esc(titleOf(e)) + '<div class="mono">' + esc(e.rule_id) + "</div></td>" +
        '<td class="mono">' + esc(e.subject) + "</td>" +
        '<td class="mono">' + esc(e.detail) + "</td>" +
        '<td><button class="btn small" data-ack="' + esc(e.id) + '">' + esc(t("ack")) + "</button></td>" +
        "</tr>";
    }).join("");
    el("events-empty").classList.toggle("hide", rows.length > 0);
  }

  function renderQuarantine() {
    var items = CACHE.quarantine || [];
    var tbody = el("quar-table").querySelector("tbody");
    tbody.innerHTML = items.map(function (q) {
      var restored = !!q.restored_at;
      return "<tr>" +
        '<td class="mono">' + esc(fmtTime(q.created_at)) + "</td>" +
        '<td class="mono">' + esc(q.original_path) + "</td>" +
        "<td>" + esc(q.rule_id || "") + "</td>" +
        "<td>" + esc(fmtSize(q.size)) + "</td>" +
        '<td class="mono">' + esc((q.sha256 || "").slice(0, 16)) + "</td>" +
        "<td>" + (restored
          ? '<span class="mono">' + esc(t("restored_to")) + ": " + esc(q.restore_path || "") + "</span>"
          : '<button class="btn small" data-restore="' + esc(q.id) + '">' + esc(t("restore")) + "</button>") +
        "</td></tr>";
    }).join("");
    el("quar-empty").classList.toggle("hide", items.length > 0);
  }

  function renderRules() {
    var rules = CACHE.rules || [];
    el("rules-list").innerHTML = rules.map(function (r) {
      var title = LANG === "ar" ? r.title_ar : r.title_en;
      var desc = LANG === "ar" ? r.desc_ar : r.desc_en;
      var options = ["critical", "high", "medium", "low", "info"].map(function (sev) {
        return '<option value="' + sev + '"' + (r.severity === sev ? " selected" : "") + ">" + sev + "</option>";
      }).join("");
      return '<div class="rule' + (r.enabled ? "" : " disabled") + '" data-rule="' + esc(r.id) + '">' +
        '<div><div class="rule-title"><span class="rule-tag">' + esc(r.category) + "</span>" + esc(title) + "</div>" +
        '<div class="rule-desc">' + esc(desc) + "</div></div>" +
        '<select class="input select rule-sev" data-rule-id="' + esc(r.id) + '">' + options + "</select>" +
        '<label class="switch"><input type="checkbox" class="rule-toggle" data-rule-id="' + esc(r.id) + '"' +
        (r.enabled ? " checked" : "") + "><span></span></label></div>";
    }).join("");
  }

  function loadState() {
    return api("/api/state").then(function (data) { CACHE.state = data; renderState(); });
  }

  function loadEvents() {
    var q = el("event-search").value.trim();
    var sev = el("event-severity").value;
    var url = "/api/events?limit=200" + (q ? "&q=" + encodeURIComponent(q) : "") + (sev ? "&severity=" + sev : "");
    return api(url).then(function (data) { CACHE.events = data.events || []; renderEvents(); });
  }

  function loadQuarantine() {
    return api("/api/quarantine").then(function (data) { CACHE.quarantine = data.items || []; renderQuarantine(); });
  }

  function loadRules() {
    return api("/api/rules").then(function (data) { CACHE.rules = data.rules || []; renderRules(); });
  }

  function loadSettings() {
    return api("/api/settings").then(function (data) { CACHE.settings = data; fillSettingsForm(); });
  }

  function fillSettingsForm() {
    var s = CACHE.settings;
    if (!s) return;
    var form = el("settings-form");
    var p = s.platform || {};
    var a = s.agent || {};
    var r = s.reputation || {};
    form.base_url.value = p.base_url || "";
    form.events_table.value = p.events_table || "security_events";
    form.device_name.value = p.device_name || "";
    form.publishable_key.value = p.publishable_key || "";
    if (!form.auth_email.value) form.auth_email.value = p.auth_email || "";
    if (document.activeElement !== form.auth_password) { /* keep what the user typed */ }
    form.scan_interval_seconds.value = a.scan_interval_seconds || 20;
    form.file_scan_interval_seconds.value = a.file_scan_interval_seconds || 30;
    form.quarantine_min_severity.value = a.quarantine_min_severity || "high";
    form.notify_min_severity.value = a.notify_min_severity || "medium";
    form.notify.checked = !!a.notify;
    form.reputation_enabled.checked = !!r.enabled;
    form.api_key_env.value = r.api_key_env || "THERTIX_VT_API_KEY";
    form.cache_ttl_hours.value = r.cache_ttl_hours || 168;

    var ing = s.ingest || {};
    var scn = s.scanner || {};
    var usb = s.usb || {};
    form.ingest_url.value = ing.url || "";
    form.ingest_device.value = ing.device_name || p.device_name || "";
    form.ingest_token.value = "";
    form.ingest_token.placeholder = ing.token_present ? "key already saved - type to replace" : "paste once, kept on this PC";
    form.usb_enabled.checked = usb.enabled !== false;
    form.usb_block.checked = usb.block_malicious !== false;
    form.usb_block_suspicious.checked = !!usb.block_suspicious;
    form.scanner_defender.checked = scn.use_defender !== false;
    form.scanner_auto.checked = scn.auto_scan_new_files !== false;
    var ran = s.ransomware || {};
    form.ransomware_enabled.checked = ran.enabled !== false;
    form.ransomware_action.value = ran.action || "suspend";

    var auth = s.auth || {};
    var authCard = el("auth-card");
    var openCard = el("open-access-card");
    if (authCard && openCard) {
      authCard.style.display = auth.open_access ? "none" : "";
      openCard.style.display = auth.open_access ? "" : "none";
    }
    var authResult = el("auth-result");
    authResult.textContent = auth.signed_in
      ? (t("signed_in_as") + " " + (auth.email || ""))
      : t("not_signed_in");
    authResult.className = "result " + (auth.signed_in ? "ok" : "");

    var folders = ["Downloads", "Desktop", "Documents", "Temp"];
    var current = a.watch_folders || [];
    el("watch-folders").innerHTML = '<span class="hint" style="width:100%">' + esc(t("folders")) + "</span>" +
      folders.map(function (name) {
        return '<label><input type="checkbox" name="watch_folder" value="' + name + '"' +
          (current.indexOf(name) >= 0 ? " checked" : "") + "> " + name + "</label>";
      }).join("");

    var repState = s.reputation_status || {};
    el("rep-state").textContent = repState.enabled
      ? (repState.key_present ? "enabled - key present in " + repState.key_env : "enabled - no key in " + repState.key_env)
      : "disabled";
  }

  function collectSettings() {
    var form = el("settings-form");
    var folders = Array.prototype.slice.call(form.querySelectorAll('input[name="watch_folder"]:checked'))
      .map(function (n) { return n.value; });
    return {
      base_url: form.base_url.value.trim(),
      events_table: form.events_table.value.trim(),
      device_name: form.device_name.value.trim(),
      publishable_key: form.publishable_key.value.trim(),
      auth_email: form.auth_email.value.trim(),
      scan_interval_seconds: Number(form.scan_interval_seconds.value || 20),
      file_scan_interval_seconds: Number(form.file_scan_interval_seconds.value || 30),
      quarantine_min_severity: form.quarantine_min_severity.value,
      notify_min_severity: form.notify_min_severity.value,
      notify: form.notify.checked,
      watch_folders: folders,
      reputation_enabled: form.reputation_enabled.checked,
      api_key_env: form.api_key_env.value.trim(),
      cache_ttl_hours: Number(form.cache_ttl_hours.value || 168),
      ingest_url: form.ingest_url.value.trim(),
      ingest_device: form.ingest_device.value.trim(),
      ingest_token: form.ingest_token.value.trim(),
      usb_enabled: form.usb_enabled.checked,
      usb_block: form.usb_block.checked,
      usb_block_suspicious: form.usb_block_suspicious.checked,
      scanner_defender: form.scanner_defender.checked,
      scanner_auto: form.scanner_auto.checked,
      ransomware_enabled: form.ransomware_enabled.checked,
      ransomware_action: form.ransomware_action.value,
      language: LANG
    };
  }

  function bind() {
    document.addEventListener("click", function (event) {
      var target = event.target.closest("[data-view],[data-goto],[data-ack],[data-restore],[data-lang],[data-usb-scan],[data-ran-restore]");
      if (!target) return;
      if (target.hasAttribute("data-view")) { setView(target.getAttribute("data-view")); return; }
      if (target.hasAttribute("data-goto")) { setView(target.getAttribute("data-goto")); return; }
      if (target.hasAttribute("data-lang")) {
        LANG = target.getAttribute("data-lang");
        applyLanguage();
        api("/api/language", { lang: LANG }).catch(function () {});
        loadRules();
        loadEvents();
        return;
      }
      if (target.hasAttribute("data-ack")) {
        api("/api/events/ack", { id: Number(target.getAttribute("data-ack")) })
          .then(function () { toast(t("ack_done"), true); return loadEvents(); })
          .catch(function (err) { toast(err.message); });
        return;
      }
      if (target.hasAttribute("data-ran-restore")) {
        restoreSaved([Number(target.getAttribute("data-ran-restore"))]);
        return;
      }
      if (target.hasAttribute("data-usb-scan")) {
        var root = target.getAttribute("data-usb-scan");
        target.disabled = true;
        api("/api/usb/scan", { root: root })
          .then(function (data) {
            var drive = data.drive || {};
            toast(root + ": " + (drive.verdict || "done") + " (" + ((drive.blocked || []).length) + " " + t("dev_blocked_n") + ")", true);
            return Promise.all([loadScan(), loadState(), loadEvents(), loadQuarantine()]);
          })
          .catch(function (err) { toast(err.message); })
          .then(function () { target.disabled = false; });
        return;
      }
      if (target.hasAttribute("data-restore")) {
        if (!window.confirm(t("confirm_restore"))) return;
        api("/api/quarantine/restore", { id: Number(target.getAttribute("data-restore")) })
          .then(function (data) {
            toast(t("restored_to") + ": " + (data.result && data.result.restored_to), true);
            return Promise.all([loadQuarantine(), loadState()]);
          })
          .catch(function (err) { toast(err.message); });
      }
    });

    el("btn-ran-restore").addEventListener("click", function () { restoreSaved(null); });
    el("btn-ran-resume").addEventListener("click", function () {
      var out = el("ran-result");
      api("/api/ransomware/resume", {}).then(function (data) {
        var list = data.result || [];
        out.className = "result " + (list.length ? "ok" : "");
        out.textContent = list.length
          ? list.map(function (r) { return "pid " + r.pid + ": " + (r.ok ? "resumed" : r.how); }).join(", ")
          : "nothing suspended";
        return loadRansom();
      }).catch(function (err) { out.textContent = err.message; });
    });
    el("btn-scan-path").addEventListener("click", runScan);
    el("scan-path").addEventListener("keydown", function (event) {
      if (event.key === "Enter") { event.preventDefault(); runScan(); }
    });
    el("btn-report-test").addEventListener("click", function () {
      var out = el("report-result");
      out.className = "result";
      out.textContent = "...";
      api("/api/report/test", {}).then(function (data) {
        var result = data.result || {};
        out.className = "result " + (result.ok ? "ok" : "bad");
        out.textContent = result.message || "";
      }).catch(function (err) { out.textContent = err.message; });
    });
    el("btn-report-now").addEventListener("click", function () {
      var out = el("report-result");
      out.textContent = "...";
      api("/api/report/now", {}).then(function (data) {
        var result = data.result || {};
        out.className = "result " + (result.ok ? "ok" : "bad");
        out.textContent = result.message || "";
        return loadState();
      }).catch(function (err) { out.textContent = err.message; });
    });
    el("event-search").addEventListener("input", debounce(loadEvents, 300));
    el("event-severity").addEventListener("change", loadEvents);
    el("btn-scan").addEventListener("click", function () {
      el("btn-scan").disabled = true;
      api("/api/scan-now", {}).then(function (data) {
        toast("+" + data.new_events + " event(s)", true);
        return Promise.all([loadState(), loadEvents()]);
      }).catch(function (err) { toast(err.message); })
        .then(function () { el("btn-scan").disabled = false; });
    });
    el("btn-test").addEventListener("click", function () {
      el("conn-result").className = "result";
      el("conn-result").textContent = "...";
      api("/api/test-connection", {}).then(function (data) {
        var r = data.result || {};
        el("conn-result").className = "result " + (r.ok ? "ok" : "bad");
        el("conn-result").textContent = r.message || "";
      }).catch(function (err) {
        el("conn-result").className = "result bad";
        el("conn-result").textContent = err.message;
      });
    });
    el("btn-sync").addEventListener("click", function () {
      api("/api/sync-now", {}).then(function (data) {
        var r = data.result || {};
        toast(r.message || "", r.ok !== false);
        return loadState();
      }).catch(function (err) { toast(err.message); });
    });
    el("btn-signin").addEventListener("click", function () {
      var form = el("settings-form");
      var email = form.auth_email.value.trim();
      var password = form.auth_password.value;
      el("auth-result").className = "result";
      el("auth-result").textContent = "...";
      api("/api/auth/signin", { email: email, password: password })
        .then(function (data) {
          form.auth_password.value = "";
          el("auth-result").className = "result ok";
          el("auth-result").textContent = t("signin_ok") + " " + (data.email || email);
          return Promise.all([loadSettings(), loadState()]);
        })
        .catch(function (err) {
          el("auth-result").className = "result bad";
          el("auth-result").textContent = err.message;
        });
    });
    el("btn-signout").addEventListener("click", function () {
      api("/api/auth/signout", {}).then(function () {
        toast(t("signed_out"), true);
        return Promise.all([loadSettings(), loadState()]);
      }).catch(function (err) { toast(err.message); });
    });
    el("settings-form").addEventListener("submit", function (event) {
      event.preventDefault();
      var payload = collectSettings();
      Promise.resolve()
        .then(function () { return api("/api/settings", payload); })
        .then(function () {
          el("save-result").className = "result ok";
          el("save-result").textContent = t("saved");
          return Promise.all([loadSettings(), loadState()]);
        })
        .catch(function (err) {
          el("save-result").className = "result bad";
          el("save-result").textContent = err.message;
        });
    });

    el("rules-list").addEventListener("change", function () {
      var toggles = Array.prototype.slice.call(document.querySelectorAll(".rule-toggle"));
      var disabled = toggles.filter(function (n) { return !n.checked; })
        .map(function (n) { return n.getAttribute("data-rule-id"); });
      var overrides = {};
      Array.prototype.forEach.call(document.querySelectorAll(".rule-sev"), function (select) {
        var id = select.getAttribute("data-rule-id");
        var rule = (CACHE.rules || []).filter(function (r) { return r.id === id; })[0];
        if (rule && select.value !== rule.default_severity) overrides[id] = select.value;
      });
      api("/api/rules", { disabled_rules: disabled, severity_overrides: overrides })
        .then(function (data) { CACHE.rules = data.rules || []; renderRules(); })
        .catch(function (err) { toast(err.message); });
    });
  }

  function debounce(fn, ms) {
    var timer = null;
    return function () {
      clearTimeout(timer);
      timer = setTimeout(fn, ms);
    };
  }

  function poll() {
    loadState().catch(function () {});
    if (VIEW === "events" || VIEW === "overview") loadEvents().catch(function () {});
    if (VIEW === "devices") loadScan().catch(function () {});
    if (VIEW === "ransomware") loadRansom().catch(function () {});
  }

  function boot() {
    if (boot.done) return;
    boot.done = true;
    try {
      var params = new URLSearchParams(window.location.search);
      if (params.get("lang") === "ar") LANG = "ar";
      if (params.get("lang") === "en") LANG = "en";
    } catch (e) { /* older engine */ }
    var hashView = (window.location.hash || "").replace("#", "");
    if (hashView && document.getElementById("view-" + hashView)) VIEW = hashView;
    bind();
    applyLanguage();
    setView(VIEW);
    Promise.all([loadState(), loadEvents(), loadQuarantine()]).catch(function (err) {
      toast("Cannot reach the agent: " + err.message);
    });
    setInterval(poll, 5000);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
