"""Detection rule catalogue (bilingual).

Every rule carries an English and Arabic title/description. Severities are
defaults; the user can override them per rule from the Rules tab, and can
disable any rule.
"""
from __future__ import annotations

from typing import Dict, List

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def severity_rank(sev: str) -> int:
    return SEVERITY_RANK.get((sev or "info").lower(), 0)


RULES: List[Dict[str, str]] = [
    {
        "id": "proc_unusual_path",
        "category": "process",
        "severity": "high",
        "title_en": "Process started from a temporary or unusual path",
        "title_ar": "عملية بدأت من مسار مؤقت أو غير معتاد",
        "desc_en": "A program was launched from a temp, download, public or recycle folder. Malware and droppers commonly run from these locations.",
        "desc_ar": "تم تشغيل برنامج من مجلد مؤقت أو تنزيلات أو مجلد عام. البرمجيات الخبيثة تعمل عادة من هذه المواقع.",
    },
    {
        "id": "proc_masquerade",
        "category": "process",
        "severity": "critical",
        "title_en": "System process name running from the wrong location",
        "title_ar": "اسم عملية نظام يعمل من مسار خاطئ",
        "desc_en": "A well known Windows process name was found running outside the Windows system folders. This is a classic masquerading technique.",
        "desc_ar": "اسم عملية ويندوز معروف يعمل خارج مجلدات النظام. هذه تقنية تمويه شائعة.",
    },
    {
        "id": "proc_encoded_powershell",
        "category": "process",
        "severity": "high",
        "title_en": "Encoded PowerShell command line",
        "title_ar": "سطر أوامر PowerShell مُرمّز",
        "desc_en": "PowerShell was started with a base64 encoded command or a hidden window. Attackers use this to hide what they run.",
        "desc_ar": "تم تشغيل PowerShell بأمر مُرمّز base64 أو بنافذة مخفية. يستخدم المهاجمون ذلك لإخفاء ما يشغلونه.",
    },
    {
        "id": "proc_lolbin",
        "category": "process",
        "severity": "high",
        "title_en": "System tool used to run remote or scripted code",
        "title_ar": "أداة نظام تستخدم لتشغيل كود بعيد أو سكربت",
        "desc_en": "mshta, regsvr32, rundll32, certutil, bitsadmin or a script host was launched with remote or encoded arguments.",
        "desc_ar": "تم تشغيل mshta أو regsvr32 أو rundll32 أو certutil أو bitsadmin أو مضيف سكربت بمعاملات بعيدة أو مُرمّزة.",
    },
    {
        "id": "net_unusual_port",
        "category": "network",
        "severity": "medium",
        "title_en": "Outbound connection to an unusual port",
        "title_ar": "اتصال خارجي بمنفذ غير معتاد",
        "desc_en": "A process opened an outbound connection to a port that normal desktop software rarely uses.",
        "desc_ar": "فتحت عملية اتصالاً خارجياً بمنفذ نادراً ما تستخدمه برامج سطح المكتب العادية.",
    },
    {
        "id": "net_unusual_process",
        "category": "network",
        "severity": "high",
        "title_en": "Connection from a process outside program folders",
        "title_ar": "اتصال من عملية خارج مجلدات البرامج",
        "desc_en": "A program running from a temp or user folder opened an outbound connection to a non standard port.",
        "desc_ar": "برنامج يعمل من مجلد مؤقت أو مجلد مستخدم فتح اتصالاً خارجياً بمنفذ غير قياسي.",
    },
    {
        "id": "file_double_extension",
        "category": "file",
        "severity": "high",
        "title_en": "File with a double extension",
        "title_ar": "ملف بامتداد مزدوج",
        "desc_en": "The file name looks like a document but ends with an executable or script extension, for example invoice.pdf.exe.",
        "desc_ar": "اسم الملف يبدو كمستند لكنه ينتهي بامتداد تنفيذي أو سكربت، مثل invoice.pdf.exe.",
    },
    {
        "id": "file_executable_in_user_folder",
        "category": "file",
        "severity": "medium",
        "title_en": "Executable or script in a user folder",
        "title_ar": "ملف تنفيذي أو سكربت في مجلد المستخدم",
        "desc_en": "An executable, installer or script was written to Downloads, Desktop, Documents or a temp folder.",
        "desc_ar": "تمت كتابة ملف تنفيذي أو مثبّت أو سكربت في التنزيلات أو سطح المكتب أو المستندات أو مجلد مؤقت.",
    },
    {
        "id": "file_browser_dropped_script",
        "category": "file",
        "severity": "high",
        "title_en": "Script dropped while a browser is running",
        "title_ar": "سكربت تم إسقاطه أثناء تشغيل المتصفح",
        "desc_en": "A script file appeared in a download folder while a browser was open. Drive by downloads often look like this.",
        "desc_ar": "ظهر ملف سكربت في مجلد التنزيلات أثناء فتح المتصفح. التنزيلات الخفية تبدو غالباً بهذا الشكل.",
    },
    {
        "id": "file_macro_document",
        "category": "file",
        "severity": "low",
        "title_en": "Macro enabled Office document",
        "title_ar": "مستند أوفيس مع ماكرو",
        "desc_en": "A macro enabled document (.docm, .xlsm, .xlam) was written to a user folder. Macros are a common malware delivery route.",
        "desc_ar": "تمت كتابة مستند أوفيس مع ماكرو (.docm، .xlsm، .xlam) في مجلد مستخدم. الماكرو طريق شائع لنشر البرمجيات الخبيثة.",
    },
    {
        "id": "hash_bad_reputation",
        "category": "reputation",
        "severity": "critical",
        "title_en": "File hash flagged by reputation lookup",
        "title_ar": "بصمة الملف مرفوضة من فحص السمعة",
        "desc_en": "The SHA-256 of a downloaded file is reported as malicious by the configured public reputation source.",
        "desc_ar": "بصمة SHA-256 لملف تم تنزيله مُبلّغ عنها كخبيثة من مصدر السمعة العام المُهيّأ.",
    },
    {
        "id": "proc_new_autorun",
        "category": "process",
        "severity": "medium",
        "title_en": "New startup entry",
        "title_ar": "مدخل بدء تشغيل جديد",
        "desc_en": "A new program was added to the user or machine startup keys since the last scan.",
        "desc_ar": "تمت إضافة برنامج جديد إلى مفاتيح بدء التشغيل للمستخدم أو الجهاز منذ آخر فحص.",
    },
    {
        "id": "client_hash_signature",
        "category": "malware",
        "severity": "critical",
        "title_en": "File matches a known bad signature",
        "title_ar": "الملف مطابق لبصمة خبيثة معروفة",
        "desc_en": "The SHA-256 of the file, or a marker string inside it, matches the local signature list. This is a signature hit, not a guess.",
        "desc_ar": "بصمة SHA-256 للملف أو علامة داخله مطابقة لقائمة التوقيعات المحلية. هذه إصابة توقيع، وليست تخميناً.",
    },
    {
        "id": "client_file_threat",
        "category": "malware",
        "severity": "high",
        "title_en": "Content scanner found a malicious file",
        "title_ar": "فاحص المحتوى وجد ملفاً خبيثاً",
        "desc_en": "The file's content matched enough rules to be treated as malicious, or Windows Defender flagged it. The exact rules are on the event.",
        "desc_ar": "محتوى الملف طابق قواعد كافية لاعتباره خبيثاً، أو أن ويندوز ديفندر أبلغ عنه. القواعد نفسها مسجلة على الحدث.",
    },
    {
        "id": "client_file_suspicious",
        "category": "malware",
        "severity": "medium",
        "title_en": "Content scanner found a suspicious file",
        "title_ar": "فاحص المحتوى وجد ملفاً مريباً",
        "desc_en": "The file matched some rules but not enough to call it malicious. It is reported and left where it is unless the policy says otherwise.",
        "desc_ar": "الملف طابق بعض القواعد لكن ليس بما يكفي لاعتباره خبيثاً. يتم الإبلاغ عنه ويُترك في مكانه إلا إذا قالت السياسة غير ذلك.",
    },
    {
        "id": "usb_device_blocked",
        "category": "device",
        "severity": "critical",
        "title_en": "USB drive scanned and its threats blocked",
        "title_ar": "تم فحص الفلاشة ومنع ملفاتها الخبيثة",
        "desc_en": "A removable drive was scanned when it was plugged in. The files it carried were moved to quarantine or renamed so they cannot be opened.",
        "desc_ar": "تم فحص فلاشة عند توصيلها. الملفات الخطرة نُقلت إلى الحجر أو أُعيد تسميتها حتى لا تُفتح.",
    },
    {
        "id": "usb_autorun",
        "category": "device",
        "severity": "high",
        "title_en": "autorun.inf removed from a USB drive",
        "title_ar": "تمت إزالة autorun.inf من الفلاشة",
        "desc_en": "A drive that starts a program when it is opened is the classic USB attack, so the file is removed whether or not it looks malicious.",
        "desc_ar": "الفلاشة التي تشغّل برنامجاً عند فتحها هي هجوم USB الكلاسيكي، لذلك يُزال الملف سواء بدا خبيثاً أم لا.",
    },
    {
        "id": "ransomware_behaviour",
        "category": "malware",
        "severity": "critical",
        "title_en": "Ransomware behaviour stopped",
        "title_ar": "تم إيقاف سلوك فدية",
        "desc_en": "Many files were modified or renamed in a few seconds inside a watched folder, which is what encryption looks like while it runs. The writer was suspended or killed and the changed files were saved so they can be restored.",
        "desc_ar": "ملفات كثيرة اتعدلت أو اتغير اسمها في ثواني داخل مجلد مراقب، وده شكل التشفير وهو شغال. العملية المسؤولة اتوقفت أو اتقتلت، والملفات اللي اتغيرت اتحفظت لاستعادتها.",
    },
]

RULES_BY_ID: Dict[str, Dict[str, str]] = {r["id"]: r for r in RULES}


def rule_title(rule_id: str, lang: str = "en") -> str:
    rule = RULES_BY_ID.get(rule_id)
    if not rule:
        return rule_id
    return rule["title_ar"] if lang.startswith("ar") else rule["title_en"]


def rule_desc(rule_id: str, lang: str = "en") -> str:
    rule = RULES_BY_ID.get(rule_id)
    if not rule:
        return ""
    return rule["desc_ar"] if lang.startswith("ar") else rule["desc_en"]
