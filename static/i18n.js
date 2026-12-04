/**
 * SCOUT Centralized Internationalization (i18n) & RTL/LTR Engine
 * Supports: English ('en', LTR) and Arabic ('ar', RTL)
 */
(function (global) {
  'use strict';

  const STORAGE_KEY = 'scout_lang';
  const SUPPORTED_LANGS = ['en', 'ar'];
  const DEFAULT_LANG = 'en';

  const TRANSLATIONS = {
    en: {
      // Common & Language Switcher
      'lang.switchTo': 'العربية',
      'lang.switchLabel': 'Switch language to Arabic',
      'lang.current': 'EN',
      'common.close': 'Close',
      'common.cancel': 'Cancel',
      'common.save': 'Save',
      'common.saveChanges': 'Save Changes',
      'common.delete': 'Delete',
      'common.edit': 'Edit',
      'common.view': 'View',
      'common.details': 'Details',
      'common.confirm': 'Confirm',
      'common.back': 'Back',
      'common.next': 'Next',
      'common.previous': 'Previous',
      'common.search': 'Search',
      'common.filter': 'Filter',
      'common.all': 'All',
      'common.refresh': 'Refresh',
      'common.loading': 'Loading...',
      'common.noData': 'No data available',
      'common.actions': 'Actions',
      'common.status': 'Status',
      'common.yes': 'Yes',
      'common.no': 'No',
      'common.enabled': 'Enabled',
      'common.disabled': 'Disabled',
      'common.active': 'Active',
      'common.inactive': 'Inactive',
      'common.unknown': 'Unknown',
      'common.na': 'N/A',
      'common.darkMode': 'Dark Mode',
      'common.lightMode': 'Light Mode',
      'common.toggleTheme': 'Toggle Theme',
      'common.switchToLight': 'Switch to Light Mode',
      'common.switchToDark': 'Switch to Dark Mode',
      'common.homePage': 'Home Page',
      'common.signIn': 'Sign In',
      'common.getStarted': 'Get Started',
      'common.signOut': 'Sign Out',
      'common.operator': 'Operator',
      'common.user': 'User',
      'common.admin': 'Admin',

      // Statuses & Internal Value Mappings
      'status.open': 'Open',
      'status.closed': 'Closed',
      'status.filtered': 'Filtered',
      'status.active': 'Active',
      'status.inactive': 'Inactive',
      'status.pending': 'Pending',
      'status.approved': 'Approved',
      'status.rejected': 'Rejected',
      'status.expired': 'Expired',
      'status.cancelled': 'Cancelled',
      'status.suspended': 'Suspended',
      'status.disabled': 'Disabled',
      'status.running': 'Running',
      'status.stopped': 'Stopped',
      'status.idle': 'Idle',
      'status.completed': 'Completed',
      'status.failed': 'Failed',
      'status.online': 'Online',
      'status.offline': 'Offline',
      'status.healthy': 'Healthy',
      'status.benign': 'Benign',
      'status.normal': 'Normal',
      'status.malicious': 'Malicious',
      'status.attack': 'Attack',
      'status.critical': 'Critical',
      'status.high': 'High',
      'status.medium': 'Medium',
      'status.low': 'Low',
      'status.free': 'Free',
      'status.paid': 'Paid',
      'status.admin': 'Admin',
      'status.user': 'User',
      'status.verified': 'Verified',
      'status.unverified': 'Unverified',

      // Auth Pages (Login & Register)
      'auth.login.pageTitle': 'SCOUT — Sign In | Threat Defense & Telemetry',
      'auth.login.title': 'Sign In to SCOUT',
      'auth.login.subtitle': 'Autonomous Real-Time Threat Telemetry & Cybersecurity Defense',
      'auth.login.identifierLabel': 'Email Address or Phone Number',
      'auth.login.identifierPlaceholder': 'e.g. analyst@domain.com or +1 (555) 123-4567',
      'auth.login.passwordLabel': 'Password',
      'auth.login.passwordPlaceholder': 'Enter your password',
      'auth.login.submitBtn': 'Sign In',
      'auth.login.signingIn': 'Signing in...',
      'auth.login.noAccount': "Don't have an account?",
      'auth.login.createAccount': 'Create an account',
      'auth.login.backToPublic': 'Back to Public Overview',
      'auth.login.showPassword': 'Toggle password visibility',
      'auth.login.footerMeta': 'End-to-end encrypted session • Zero telemetry compromise',

      'auth.register.pageTitle': 'SCOUT — Create Account | Threat Defense & Telemetry',
      'auth.register.title': 'Create SCOUT Account',
      'auth.register.subtitle': 'Autonomous Real-Time Threat Telemetry & Cybersecurity Defense',
      'auth.register.fullNameLabel': 'Full Name',
      'auth.register.fullNamePlaceholder': 'e.g. Jane Doe',
      'auth.register.usernameLabel': 'Username',
      'auth.register.usernamePlaceholder': 'e.g. alex_soc',
      'auth.register.emailLabel': 'Email Address',
      'auth.register.emailPlaceholder': 'analyst@domain.com',
      'auth.register.phoneLabel': 'Phone Number',
      'auth.register.phoneOptional': '(Optional)',
      'auth.register.phonePlaceholder': '+1 (555) 123-4567 or 01001234567',
      'auth.register.passwordLabel': 'Password',
      'auth.register.passwordPlaceholder': 'Enter 8-digit password (0-9)',
      'auth.register.confirmPasswordLabel': 'Confirm Password',
      'auth.register.confirmPasswordPlaceholder': 'Re-enter 8-digit password',
      'auth.register.ruleLength': 'Exactly 8 digits',
      'auth.register.ruleDigits': 'Numbers only (0–9)',
      'auth.register.ruleMatch': 'Passwords match',
      'auth.register.submitBtn': 'Create Account',
      'auth.register.creating': 'Creating Account...',
      'auth.register.hasAccount': 'Already have an account?',
      'auth.register.signInLink': 'Sign In',
      'auth.register.backToPublic': 'Back to Public Overview',
      'auth.register.footerMeta': 'End-to-end encrypted session • Enterprise role governance',

      'auth.session.signedIn': 'You are currently signed in.',
      'auth.session.signedInAs': 'Signed in as {name} ({role}). Redirecting...',
      'auth.session.goToWorkspace': 'Go to Workspace',
      'auth.session.goToDashboard': 'Go to Dashboard',
      'auth.session.goToAdmin': 'Go to Admin Console',
      'auth.session.goToPlans': 'View Subscription Plans',
      'auth.session.suspended': 'Account suspended. Operational and subscription features are restricted.',
      'auth.session.viewAccountStatus': 'View Account Status',
      'auth.err.enterCredentials': 'Please enter your email or phone number and password.',
      'auth.err.invalidCredentials': 'Invalid credentials.',
      'auth.err.authFailed': 'Authentication failed. Please verify your credentials.',
      'auth.err.networkError': 'Network error: Unable to connect to authentication server. Please check your network connection.',
      'auth.err.regNetworkError': 'Network error: Unable to connect to registration server. Please check your connection.',
      'auth.err.fillRequired': 'Please fill in all required fields.',
      'auth.err.enterFullName': 'Please enter your full name.',
      'auth.err.invalidEmail': 'Please enter a valid email address.',
      'auth.err.invalidPhone': 'Please enter a valid phone number (7-15 digits, international format supported).',
      'auth.err.passwordLengthExact': 'Password must be exactly 8 digits long.',
      'auth.err.passwordDigitsOnly': 'Password must contain numbers only (0-9) with no letters, spaces, or special characters.',
      'auth.err.passwordDigits': 'Password must be exactly 8 numeric digits (0–9).',
      'auth.err.passwordMismatch': 'Password and confirmation password do not match.',
      'auth.err.regFailed': 'Failed to create account. Please try again.',
      'auth.msg.loginSuccess': 'Authentication successful. Redirecting...',
      'auth.msg.regSuccess': 'Account created successfully! Preparing your security environment...',
      'auth.notice.authRequired': 'Authentication required to access SCOUT operational tools and dashboard.',
      'auth.notice.adminRequired': 'Authentication required to access Admin Console.',
      'auth.notice.dashboardRequired': 'Authentication required to access dashboard.',
      'auth.notice.discoveryRequired': 'Authentication required to access Network Discovery.'
    },
    ar: {
      // Common & Language Switcher
      'lang.switchTo': 'English',
      'lang.switchLabel': 'تبديل اللغة إلى الإنجليزية',
      'lang.current': 'AR',
      'common.close': 'إغلاق',
      'common.cancel': 'إلغاء',
      'common.save': 'حفظ',
      'common.saveChanges': 'حفظ التغييرات',
      'common.delete': 'حذف',
      'common.edit': 'تعديل',
      'common.view': 'عرض',
      'common.details': 'التفاصيل',
      'common.confirm': 'تأكيد',
      'common.back': 'رجوع',
      'common.next': 'التالي',
      'common.previous': 'السابق',
      'common.search': 'بحث',
      'common.filter': 'تصفية',
      'common.all': 'الكل',
      'common.refresh': 'تحديث',
      'common.loading': 'جاري التحميل...',
      'common.noData': 'لا توجد بيانات متاحة',
      'common.actions': 'الإجراءات',
      'common.status': 'الحالة',
      'common.yes': 'نعم',
      'common.no': 'لا',
      'common.enabled': 'مُفعّل',
      'common.disabled': 'مُعطّل',
      'common.active': 'نشط',
      'common.inactive': 'غير نشط',
      'common.unknown': 'غير معروف',
      'common.na': 'غير متوفر',
      'common.darkMode': 'الوضع الداكن',
      'common.lightMode': 'الوضع الفاتح',
      'common.toggleTheme': 'تبديل المظهر',
      'common.switchToLight': 'التبديل إلى الوضع الفاتح',
      'common.switchToDark': 'التبديل إلى الوضع الداكن',
      'common.homePage': 'الصفحة الرئيسية',
      'common.signIn': 'تسجيل الدخول',
      'common.getStarted': 'ابدأ الآن',
      'common.signOut': 'تسجيل الخروج',
      'common.operator': 'المستخدم',
      'common.user': 'مستخدم',
      'common.admin': 'مدير النظام',

      // Statuses & Internal Value Mappings
      'status.open': 'مفتوح',
      'status.closed': 'مغلق',
      'status.filtered': 'مُرشَّح',
      'status.active': 'نشط',
      'status.inactive': 'غير نشط',
      'status.pending': 'قيد الانتظار',
      'status.approved': 'مقبول',
      'status.rejected': 'مرفوض',
      'status.expired': 'منتهي الصلاحية',
      'status.cancelled': 'ملغى',
      'status.suspended': 'موقوف',
      'status.disabled': 'مُعطّل',
      'status.running': 'قيد التشغيل',
      'status.stopped': 'متوقف',
      'status.idle': 'خامل',
      'status.completed': 'مكتمل',
      'status.failed': 'فشل',
      'status.online': 'متصل',
      'status.offline': 'غير متصل',
      'status.healthy': 'سليم',
      'status.benign': 'آمن',
      'status.normal': 'طبيعي',
      'status.malicious': 'ضار',
      'status.attack': 'هجوم',
      'status.critical': 'حرج',
      'status.high': 'مرتفع',
      'status.medium': 'متوسط',
      'status.low': 'منخفض',
      'status.free': 'مجاني',
      'status.paid': 'مدفوع',
      'status.admin': 'مدير النظام',
      'status.user': 'مستخدم',
      'status.verified': 'موثّق',
      'status.unverified': 'غير موثّق',

      // Auth Pages (Login & Register)
      'auth.login.pageTitle': 'SCOUT — تسجيل الدخول | الدفاع السيبراني ورصد الشبكة',
      'auth.login.title': 'تسجيل الدخول إلى SCOUT',
      'auth.login.subtitle': 'منصة منصة الرصد اللحظي للتهديدات السيبرانية والحماية الذكية',
      'auth.login.identifierLabel': 'البريد الإلكتروني أو رقم الهاتف',
      'auth.login.identifierPlaceholder': 'مثال: analyst@domain.com أو +201001234567',
      'auth.login.passwordLabel': 'كلمة المرور',
      'auth.login.passwordPlaceholder': 'أدخل كلمة المرور',
      'auth.login.submitBtn': 'تسجيل الدخول',
      'auth.login.signingIn': 'جاري تسجيل الدخول...',
      'auth.login.noAccount': 'ليس لديك حساب؟',
      'auth.login.createAccount': 'إنشاء حساب جديد',
      'auth.login.backToPublic': 'العودة إلى النظرة العامة',
      'auth.login.showPassword': 'إظهار أو إخفاء كلمة المرور',
      'auth.login.footerMeta': 'جلسة مشفرة بالكامل • بدون المساس ببيانات الشبكة',

      'auth.register.pageTitle': 'SCOUT — إنشاء حساب | الدفاع السيبراني ورصد الشبكة',
      'auth.register.title': 'إنشاء حساب SCOUT',
      'auth.register.subtitle': 'منصة منصة الرصد اللحظي للتهديدات السيبرانية والحماية الذكية',
      'auth.register.fullNameLabel': 'الاسم الكامل',
      'auth.register.fullNamePlaceholder': 'مثال: سارة أحمد',
      'auth.register.usernameLabel': 'اسم المستخدم',
      'auth.register.usernamePlaceholder': 'مثال: sara_soc',
      'auth.register.emailLabel': 'البريد الإلكتروني',
      'auth.register.emailPlaceholder': 'analyst@domain.com',
      'auth.register.phoneLabel': 'رقم الهاتف',
      'auth.register.phoneOptional': '(اختياري)',
      'auth.register.phonePlaceholder': 'مثال: 01001234567',
      'auth.register.passwordLabel': 'كلمة المرور',
      'auth.register.passwordPlaceholder': '8 أرقام فقط (0-9)',
      'auth.register.confirmPasswordLabel': 'تأكيد كلمة المرور',
      'auth.register.confirmPasswordPlaceholder': 'أعد إدخال 8 أرقام',
      'auth.register.ruleLength': '8 أرقام بالضبط',
      'auth.register.ruleDigits': 'أرقام فقط (0–9)',
      'auth.register.ruleMatch': 'تطابق كلمتي المرور',
      'auth.register.submitBtn': 'إنشاء حساب',
      'auth.register.creating': 'جاري إنشاء الحساب...',
      'auth.register.hasAccount': 'لديك حساب بالفعل؟',
      'auth.register.signInLink': 'تسجيل الدخول',
      'auth.register.backToPublic': 'العودة إلى النظرة العامة',
      'auth.register.footerMeta': 'جلسة مشفرة بالكامل • حوكمة صلاحيات المؤسسات',

      'auth.session.signedIn': 'أنت مسجل الدخول حالياً.',
      'auth.session.signedInAs': 'تم تسجيل الدخول باسم {name} ({role}). جاري إعادة التوجيه...',
      'auth.session.goToWorkspace': 'الانتقال إلى مساحة العمل',
      'auth.session.goToDashboard': 'الانتقال إلى لوحة التحكم',
      'auth.session.goToAdmin': 'الانتقال إلى لوحة الإدارة',
      'auth.session.goToPlans': 'عرض باقات الاشتراك',
      'auth.session.suspended': 'الحساب موقوف. تم تقييد الميزات التشغيلية والاشتراكات.',
      'auth.session.viewAccountStatus': 'عرض حالة الحساب',
      'auth.err.enterCredentials': 'يرجى إدخال البريد الإلكتروني أو رقم الهاتف وكلمة المرور.',
      'auth.err.invalidCredentials': 'بيانات الدخول غير صحيحة.',
      'auth.err.authFailed': 'فشلت المصادقة. يرجى التحقق من بيانات الدخول.',
      'auth.err.networkError': 'خطأ في الشبكة: تعذر الاتصال بخادم المصادقة. يرجى التحقق من اتصال الشبكة.',
      'auth.err.regNetworkError': 'خطأ في الشبكة: تعذر الاتصال بخادم التسجيل. يرجى التحقق من الاتصال.',
      'auth.err.fillRequired': 'يرجى تعبئة جميع الحقول المطلوبة.',
      'auth.err.enterFullName': 'يرجى إدخال الاسم الكامل.',
      'auth.err.invalidEmail': 'يرجى إدخال بريد إلكتروني صحيح.',
      'auth.err.invalidPhone': 'يرجى إدخال رقم هاتف صحيح (من 7 إلى 15 رقماً، ويدعم الصيغة الدولية).',
      'auth.err.passwordLengthExact': 'يجب أن تتكون كلمة المرور من 8 أرقام بالضبط.',
      'auth.err.passwordDigitsOnly': 'يجب أن تحتوي كلمة المرور على أرقام فقط (0–9) دون حروف أو مسافات أو رموز.',
      'auth.err.passwordDigits': 'يجب أن تتكون كلمة المرور من 8 أرقام فقط (0–9).',
      'auth.err.passwordMismatch': 'كلمة المرور وتأكيدها غير متطابقين.',
      'auth.err.regFailed': 'فشل إنشاء الحساب. يرجى المحاولة مرة أخرى.',
      'auth.msg.loginSuccess': 'تمت المصادقة بنجاح. جاري إعادة التوجيه...',
      'auth.msg.regSuccess': 'تم إنشاء الحساب بنجاح! جاري تهيئة بيئة الأمان الخاصة بك...',
      'auth.notice.authRequired': 'يجب تسجيل الدخول للوصول إلى أدوات SCOUT التشغيلية ولوحة التحكم.',
      'auth.notice.adminRequired': 'يجب تسجيل الدخول للوصول إلى لوحة تحكم الإدارة.',
      'auth.notice.dashboardRequired': 'يجب تسجيل الدخول للوصول إلى لوحة التحكم.',
      'auth.notice.discoveryRequired': 'يجب تسجيل الدخول للوصول إلى أداة اكتشاف الأجهزة على الشبكة.'
    }
  };

  function getStoredLang() {
    try {
      const saved = global.localStorage.getItem(STORAGE_KEY);
      if (SUPPORTED_LANGS.includes(saved)) return saved;
    } catch (e) {}
    return DEFAULT_LANG;
  }

  let currentLang = getStoredLang();

  function applyDocumentAttributes(lang) {
    const dir = lang === 'ar' ? 'rtl' : 'ltr';
    document.documentElement.setAttribute('lang', lang);
    document.documentElement.setAttribute('dir', dir);
    document.documentElement.setAttribute('data-lang', lang);
  }

  function registerTranslations(lang, entries) {
    if (!TRANSLATIONS[lang]) TRANSLATIONS[lang] = {};
    Object.assign(TRANSLATIONS[lang], entries);
  }

  function registerAll(map) {
    if (map.en) registerTranslations('en', map.en);
    if (map.ar) registerTranslations('ar', map.ar);
  }

  const PHRASE_MAP_AR = {};
  const origTextMap = new WeakMap();
  const origAttrMap = new WeakMap();
  let isApplying = false;
  let domObserver = null;

  function registerPhraseMap(map) {
    if (!map || typeof map !== 'object') return;
    Object.keys(map).forEach((k) => {
      const norm = String(k).replace(/\s+/g, ' ').trim();
      if (norm && map[k]) {
        PHRASE_MAP_AR[norm] = map[k];
      }
    });
  }

  function t(key, params) {
    const dict = TRANSLATIONS[currentLang] || TRANSLATIONS[DEFAULT_LANG];
    let str = dict[key];
    if (str === undefined) {
      str = TRANSLATIONS[DEFAULT_LANG][key];
    }
    if (str === undefined) {
      return key;
    }
    if (params && typeof params === 'object') {
      Object.keys(params).forEach((k) => {
        str = str.replace(new RegExp('\\{' + k + '\\}', 'g'), params[k]);
      });
    }
    return str;
  }

  function tStatus(val) {
    if (!val && val !== 0) return t('common.na');
    const normalized = String(val).trim().toLowerCase();
    const key = 'status.' + normalized;
    const dict = TRANSLATIONS[currentLang] || TRANSLATIONS[DEFAULT_LANG];
    if (dict[key] !== undefined) return dict[key];
    if (TRANSLATIONS[DEFAULT_LANG][key] !== undefined) return TRANSLATIONS[DEFAULT_LANG][key];
    return String(val);
  }

  const BACKEND_MESSAGE_MAP = {
    'Authentication required to access SCOUT operational tools and dashboard.': 'auth.notice.authRequired',
    'Authentication required to access Admin Console.': 'auth.notice.adminRequired',
    'Authentication required to access dashboard.': 'auth.notice.dashboardRequired',
    'Authentication required to access Network Discovery.': 'auth.notice.discoveryRequired'
  };

  function translateBackendMessage(msg) {
    if (!msg) return '';
    const key = BACKEND_MESSAGE_MAP[msg];
    if (key) return t(key);
    return msg;
  }

  function translateDynamicPattern(norm) {
    let m;
    if ((m = norm.match(/^RECEIVING ACCOUNTS \((\d+)\)$/i))) {
      return 'حسابات الاستلام (' + m[1] + ')';
    }
    if ((m = norm.match(/^(\d+) subscribers \((\d+) active\)$/i))) {
      return m[1] + ' مشترك (' + m[2] + ' نشط)';
    }
    if ((m = norm.match(/^(\d+) subscribers$/i))) {
      return m[1] + ' مشترك';
    }
    if ((m = norm.match(/^\((\d+) active\)$/i))) {
      return '(' + m[1] + ' نشط)';
    }
    if ((m = norm.match(/^(\d+) Scans\/Day$/i))) {
      return m[1] + ' فحص/يوم';
    }
    if ((m = norm.match(/^(\d+) Packets$/i))) {
      return m[1] + ' حزمة';
    }
    if ((m = norm.match(/^(.+?) — Tier Dossier$/i))) {
      return m[1] + ' — ملف الباقة';
    }
    if ((m = norm.match(/^(\d+)\s+Days?\s+Remaining$/i))) {
      return 'متبقي ' + m[1] + ' يوماً';
    }
    if ((m = norm.match(/^(\d+)\s+days?$/i))) {
      return m[1] + ' يوماً';
    }
    if ((m = norm.match(/^Max Concurrent Scans:\s*(\d+)$/i))) {
      return 'أقصى عدد فحوصات متزامنة: ' + m[1];
    }
    if ((m = norm.match(/^\/\s*(\d+)\s*Days?$/i))) {
      return '/ ' + m[1] + ' يوماً';
    }
    if ((m = norm.match(/^Welcome back,\s*(.+)$/i))) {
      return 'مرحباً بعودتك، ' + m[1];
    }
    if ((m = norm.match(/^(\d+)\s+Discovered$/i))) {
      return m[1] + ' مكتشف';
    }
    if ((m = norm.match(/^⚡\s*Auto Select \(Recommended:\s*(.+)\)$/i))) {
      return '⚡ اختيار تلقائي (الموصى به: ' + m[1] + ')';
    }
    if ((m = norm.match(/^Default Gateway:\s*(.+)$/i))) {
      return 'البوابة الافتراضية: ' + m[1];
    }
    if ((m = norm.match(/^Status:\s*(.+)$/i))) {
      const st = m[1].trim().toLowerCase();
      const stMap = { up: 'متصل', down: 'غير متصل', disconnected: 'غير متصل', disabled: 'معطّل', unknown: 'غير معروف' };
      return 'الحالة: ' + (stMap[st] || m[1]);
    }
    if ((m = norm.match(/^Link Speed:\s*(.+)$/i))) {
      return 'سرعة الاتصال: ' + m[1];
    }
    if ((m = norm.match(/^Auto-selected '([^']+)'\s*\(([^)]+)\):\s*Operational physical Wi-Fi adapter with active default gateway\s*\(([^)]+)\)\s*\(Physical Ethernet '([^']+)' is currently Disconnected\)\.?$/i))) {
      return "تم اختيار '" + m[1] + "' (" + m[2] + ") تلقائياً: محول Wi-Fi نشط مع بوابة افتراضية فعّالة (" + m[3] + ") (منفذ Ethernet '" + m[4] + "' غير متصل حالياً).";
    }
    if ((m = norm.match(/^Auto-selected '([^']+)'\s*\(([^)]+)\):\s*(.+)$/i))) {
      return "تم اختيار '" + m[1] + "' (" + m[2] + ") تلقائياً: محول شبكة نشط وجاهز للرصد.";
    }
    if ((m = norm.match(/^Auto-selected '([^']+)' based on active routing and packet capture capability\.?$/i))) {
      return "تم اختيار '" + m[1] + "' تلقائياً بناءً على التوجيه النشط وقدرة التقاط الحزم.";
    }
    if ((m = norm.match(/^Subscription\s*#(\d+)$/i))) {
      return 'اشتراك #' + m[1];
    }
    if ((m = norm.match(/^Subscription plan '([^']+)' created successfully\.?$/i))) {
      return "تم إنشاء باقة الاشتراك '" + m[1] + "' بنجاح.";
    }
    if ((m = norm.match(/^Plan '([^']+)' has been permanently deleted\.?$/i))) {
      return "تم حذف الباقة '" + m[1] + "' نهائياً.";
    }
    if ((m = norm.match(/^Subscription plan '([^']+)' updated successfully\.?$/i))) {
      return "تم تحديث باقة الاشتراك '" + m[1] + "' بنجاح.";
    }
    if ((m = norm.match(/^Plan "([^"]+)" has zero active or historical subscriptions/i))) {
      return 'الباقة "' + m[1] + '" لا تحتوي على أي اشتراكات نشطة أو سابقة، ويمكن حذفها نهائياً بأمان من قاعدة البيانات.';
    }
    if ((m = norm.match(/^Phase 1\/2:\s*Discovering active (?:devices|hosts) on ([^\s]+) via ARP\/ICMP\/TCP \((\d+) addresses\)\.\.\.$/i))) {
      return 'المرحلة 1/2: جاري اكتشاف الأجهزة النشطة على الشبكة ' + m[1] + ' عبر ARP/ICMP/TCP (' + m[2] + ' عنوان)...';
    }
    if ((m = norm.match(/^Phase 1\/2:\s*Discovering active hosts on ([^\s]+) \((\d+) addresses\)\.\.\.$/i))) {
      return 'المرحلة 1/2: جاري اكتشاف المضيفين النشطين على ' + m[1] + ' (' + m[2] + ' عنوان)...';
    }
    if ((m = norm.match(/^Phase 2\/2:\s*Found (\d+) active host\(s\)\.\s*Enumerating ports\.\.\.$/i))) {
      return 'المرحلة 2/2: تم العثور على ' + m[1] + ' مضيف نشط. جاري فحص المنافذ...';
    }
    if ((m = norm.match(/^Network scan complete:\s*Discovered (\d+) active host\(s\) with (\d+) open port\(s\), (\d+) closed, (\d+) filtered in ([^\s]+)\.?$/i))) {
      return 'اكتمل فحص الشبكة: تم اكتشاف ' + m[1] + ' مضيف نشط، و' + m[2] + ' منفذ مفتوح، و' + m[3] + ' مغلق، و' + m[4] + ' مُصفّى في ' + m[5] + '.';
    }
    if ((m = norm.match(/^Network scan completed\.\s*No active hosts responded in ([^\s]+)\.?$/i))) {
      return 'اكتمل فحص الشبكة. لم يستجب أي مضيف نشط في ' + m[1] + '.';
    }
    if ((m = norm.match(/^Probing hosts \((\d+)\/(\d+) checked\)\s*[—-]\s*(\d+) responsive hosts discovered$/i))) {
      return 'جاري فحص المضيفين (' + m[1] + '/' + m[2] + ') — تم اكتشاف ' + m[3] + ' مضيف مستجيب';
    }
    return null;
  }

  function applyPhraseTranslations(root) {
    if (!root || typeof document === 'undefined') return;
    const isAr = currentLang === 'ar';

    // 1. Attributes: placeholder, title, aria-label, data-tooltip
    const attrNames = ['placeholder', 'title', 'aria-label', 'data-tooltip'];
    const i18nAttrMap = {
      'placeholder': 'data-i18n-placeholder',
      'title': 'data-i18n-title',
      'aria-label': 'data-i18n-aria',
      'data-tooltip': 'data-i18n-tooltip'
    };

    const allEls = root.nodeType === 1
      ? [root, ...root.querySelectorAll('*')]
      : Array.from(root.querySelectorAll ? root.querySelectorAll('*') : []);

    allEls.forEach((el) => {
      if (!el || el.nodeType !== 1) return;
      if (el.closest && el.closest('[data-i18n-ignore]')) return;
      let saved = origAttrMap.get(el);
      attrNames.forEach((attr) => {
        if (el.hasAttribute(i18nAttrMap[attr])) return;
        const val = el.getAttribute(attr);
        if (!val) return;
        const norm = val.replace(/\s+/g, ' ').trim();
        if (isAr) {
          if (PHRASE_MAP_AR[norm]) {
            if (!saved) { saved = {}; origAttrMap.set(el, saved); }
            if (saved[attr] === undefined) saved[attr] = val;
            el.setAttribute(attr, PHRASE_MAP_AR[norm]);
          }
        } else if (saved && saved[attr] !== undefined) {
          el.setAttribute(attr, saved[attr]);
        }
      });
    });

    // 2. Text Nodes
    if (!document.createTreeWalker) return;
    const walker = document.createTreeWalker(
      root,
      NodeFilter.SHOW_TEXT,
      {
        acceptNode: function (node) {
          const parent = node.parentElement;
          if (!parent) return NodeFilter.FILTER_REJECT;
          const tag = parent.tagName;
          if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'TEXTAREA' || tag === 'CODE' || tag === 'PRE') {
            return NodeFilter.FILTER_REJECT;
          }
          if (parent.hasAttribute('data-i18n') || parent.hasAttribute('data-i18n-html') || parent.closest('[data-i18n-ignore]')) {
            return NodeFilter.FILTER_REJECT;
          }
          return NodeFilter.FILTER_ACCEPT;
        }
      }
    );

    const nodes = [];
    let curr;
    while ((curr = walker.nextNode())) {
      nodes.push(curr);
    }

    nodes.forEach((node) => {
      const raw = node.nodeValue;
      if (!raw) return;
      const norm = raw.replace(/\s+/g, ' ').trim();
      if (!norm) return;

      if (isAr) {
        const translated = PHRASE_MAP_AR[norm] || translateDynamicPattern(norm);
        if (translated) {
          if (!origTextMap.has(node)) {
            origTextMap.set(node, raw);
          }
          const lead = raw.match(/^\s*/)[0];
          const trail = raw.match(/\s*$/)[0];
          const nextVal = lead + translated + trail;
          if (node.nodeValue !== nextVal) {
            node.nodeValue = nextVal;
          }
        }
      } else {
        if (origTextMap.has(node)) {
          const origVal = origTextMap.get(node);
          if (node.nodeValue !== origVal) {
            node.nodeValue = origVal;
          }
        }
      }
    });
  }

  function applyTranslations(root) {
    const scope = root || document;
    if (!scope || !scope.querySelectorAll) return;
    isApplying = true;
    if (domObserver) {
      domObserver.disconnect();
    }
    try {
      scope.querySelectorAll('[data-i18n]').forEach((el) => {
        const key = el.getAttribute('data-i18n');
        if (key) {
          const nextText = t(key);
          if (el.textContent !== nextText) el.textContent = nextText;
        }
      });

      scope.querySelectorAll('[data-i18n-html]').forEach((el) => {
        const key = el.getAttribute('data-i18n-html');
        if (key) {
          const nextHtml = t(key);
          if (el.innerHTML !== nextHtml) el.innerHTML = nextHtml;
        }
      });

      scope.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
        const key = el.getAttribute('data-i18n-placeholder');
        if (key) el.setAttribute('placeholder', t(key));
      });

      scope.querySelectorAll('[data-i18n-title]').forEach((el) => {
        const key = el.getAttribute('data-i18n-title');
        if (key) el.setAttribute('title', t(key));
      });

      scope.querySelectorAll('[data-i18n-aria]').forEach((el) => {
        const key = el.getAttribute('data-i18n-aria');
        if (key) el.setAttribute('aria-label', t(key));
      });

      scope.querySelectorAll('[data-i18n-tooltip]').forEach((el) => {
        const key = el.getAttribute('data-i18n-tooltip');
        if (key) el.setAttribute('data-tooltip', t(key));
      });

      applyPhraseTranslations(scope === document ? document.body : scope);

      // Update page title if body or html has data-i18n-page-title
      const titleKey = document.documentElement.getAttribute('data-i18n-page-title') ||
                       (document.body && document.body.getAttribute('data-i18n-page-title'));
      if (titleKey) {
        document.title = t(titleKey);
      }

      updateLanguageSwitchers();
    } finally {
      isApplying = false;
      if (domObserver && document.body) {
        domObserver.takeRecords();
        domObserver.observe(document.body, { childList: true, subtree: true, characterData: true });
      }
    }
  }

  function updateLanguageSwitchers() {
    document.querySelectorAll('.lang-switcher-btn').forEach((btn) => {
      const labelEl = btn.querySelector('.lang-switcher-text');
      if (labelEl) {
        labelEl.textContent = t('lang.switchTo');
      }
      btn.setAttribute('aria-label', t('lang.switchLabel'));
      btn.setAttribute('title', t('lang.switchLabel'));
      btn.setAttribute('data-current-lang', currentLang);
    });
  }

  function setLanguage(lang) {
    if (!SUPPORTED_LANGS.includes(lang)) lang = DEFAULT_LANG;
    currentLang = lang;
    try {
      global.localStorage.setItem(STORAGE_KEY, lang);
    } catch (e) {}
    applyDocumentAttributes(lang);
    applyTranslations(document);
    global.dispatchEvent(new CustomEvent('scout:languagechange', {
      detail: { lang: lang, dir: lang === 'ar' ? 'rtl' : 'ltr' }
    }));
  }

  function toggleLanguage() {
    setLanguage(currentLang === 'ar' ? 'en' : 'ar');
  }

  function initLanguageSwitchers() {
    document.querySelectorAll('.lang-switcher-btn').forEach((btn) => {
      if (btn.dataset.i18nBound === 'true') return;
      btn.dataset.i18nBound = 'true';
      btn.addEventListener('click', function (e) {
        e.preventDefault();
        toggleLanguage();
      });
    });
    updateLanguageSwitchers();
  }

  function getLang() {
    return currentLang;
  }

  function isRTL() {
    return currentLang === 'ar';
  }

  function startMutationObserver() {
    if (typeof MutationObserver === 'undefined' || !document.body) return;
    if (domObserver) return;
    let pendingTimer = null;
    domObserver = new MutationObserver((mutations) => {
      if (isApplying || currentLang !== 'ar') return;
      if (pendingTimer) return;
      pendingTimer = setTimeout(() => {
        pendingTimer = null;
        if (currentLang === 'ar' && !isApplying) {
          applyTranslations(document.body);
        }
      }, 80);
    });
    domObserver.observe(document.body, { childList: true, subtree: true, characterData: true });
  }

  // Apply immediately on load
  applyDocumentAttributes(currentLang);

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () {
      applyTranslations(document);
      initLanguageSwitchers();
      startMutationObserver();
    });
  } else {
    applyTranslations(document);
    initLanguageSwitchers();
    startMutationObserver();
  }

  global.SCOUT_I18N = {
    getLang: getLang,
    isRTL: isRTL,
    setLanguage: setLanguage,
    toggleLanguage: toggleLanguage,
    t: t,
    tStatus: tStatus,
    translateBackendMessage: translateBackendMessage,
    registerTranslations: registerTranslations,
    registerAll: registerAll,
    registerPhraseMap: registerPhraseMap,
    applyTranslations: applyTranslations,
    initLanguageSwitchers: initLanguageSwitchers
  };
  global.t = t;
})(window);
