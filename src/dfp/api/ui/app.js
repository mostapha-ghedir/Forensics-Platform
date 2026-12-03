'use strict';
/* DFP workbench UI.
 * Rules: every string from the server is untrusted → DOM is built with createElement/textContent
 * only (no HTML injection, no inline styles/scripts: see CSP in api/app.py). EN + AR (RTL). */

/* ═══════════════ i18n ═══════════════ */
const I18N = {
  en: {
    'nav.overview': 'Overview', 'nav.findings': 'Findings', 'nav.graph': 'Graph', 'nav.artifacts': 'Artifacts', 'nav.custody': 'Custody',
    'btn.analyze': 'Analyze', 'btn.register': 'Add evidence', 'btn.cancel': 'Cancel', 'btn.start': 'Start analysis', 'btn.report': 'Open report',
    'btn.graph': 'Show in graph', 'btn.select': 'Select', 'btn.copy': 'Copy', 'btn.artifacts': 'View artifacts', 'btn.finding': 'Open finding', 'btn.clear': 'Clear',
    'job.idle': 'Idle', 'job.running': 'Analyzing', 'job.done': 'Analysis complete', 'job.error': 'Analysis failed',
    'ov.sev': 'Findings by severity', 'ov.top': 'Highest scoring', 'ov.run': 'Analysis log', 'ov.art': 'Artifacts extracted', 'ov.ev': 'Evidence',
    'ov.t.none': 'No evidence yet', 'ov.l.none': 'Add a memory image or disk image to begin the investigation.',
    'ov.t.ready': 'Ready to analyze', 'ov.l.ready': 'Run the analysis to extract artifacts, build the process graph and test attack hypotheses.',
    'ov.t.high1': 'One high-severity finding', 'ov.t.high': '{n} high-severity findings', 'ov.t.clean': 'No high-severity findings',
    'ov.l.found': 'Across {p} processes and {e} remote endpoints. Open the graph to see where they sit.',
    'kpi.proc': 'Processes', 'kpi.end': 'Endpoints', 'kpi.find': 'Findings', 'kpi.rel': 'Relations',
    'ov.nolog': 'No analysis has run in this session.', 'ov.noart': 'No artifacts yet. Run an analysis.', 'ov.nofind': 'Nothing scored above the reporting threshold.',
    'sev.high': 'High', 'sev.medium': 'Medium', 'sev.low': 'Low', 'sev.all': 'All',
    'ph.search-findings': 'Search findings…', 'ph.search-graph': 'Find a process, PID or address…', 'ph.search-art': 'Search all rows of this table…',
    'fd.score': 'score', 'fd.breakdown': 'How the score is built', 'fd.chain': 'Evidence chain', 'fd.entities': 'Involved entities',
    'fd.missing': 'Not observed — would raise confidence', 'fd.benign': 'Possible benign explanations', 'fd.attack': 'ATT&CK techniques',
    'fd.cluster': 'Same finding on {n} entities', 'fd.baseline': 'Matches the baseline', 'fd.prior': 'Prior', 'fd.groups': 'Signal groups', 'fd.synergy': 'Relations',
    'fd.counted': 'counted', 'fd.notcounted': 'not counted · same group', 'fd.pick': 'Select a finding to see its evidence.',
    'fd.none': 'No findings', 'fd.none.d': 'Nothing scored above the reporting threshold, or no analysis has run yet.',
    'fd.relations': '{n} relations satisfied', 'fd.note': 'Scores are uncalibrated relative rankings, not probabilities.', 'fd.formula': 'prior {p} + groups {g} + relations {s}',
    'gr.3d': '3D', 'gr.2d': '2D', 'gr.tree': 'Tree', 'gr.rotate': 'Auto-rotate', 'gr.fit': 'Fit to view', 'gr.threats': 'Focus on threats',
    'gr.proc': 'Process', 'gr.end': 'Remote endpoint', 'gr.flag': 'Flagged by a finding', 'gr.parent': 'Parent → child', 'gr.conn': 'Network connection', 'gr.handle': 'Process handle',
    'gr.empty': 'No graph yet', 'gr.empty.d': 'Run an analysis to build the process graph.', 'gr.nodes': '{n} nodes', 'gr.edges': '{e} edges',
    'gr.hint': 'Drag to rotate · Scroll to zoom · Double-click to focus', 'gr.hint2': 'Drag to pan · Scroll to zoom · Double-click to focus',
    'gr.pid': 'PID', 'gr.path': 'Image path', 'gr.id': 'Entity', 'gr.kind': 'Kind', 'gr.links': 'Connections', 'gr.findings': 'Findings on this entity', 'gr.focus': 'Entities from this finding',
    'rel.parent': 'parent', 'rel.child': 'child', 'rel.conn': 'connects to', 'rel.handle': 'handle to', 'rel.handled': 'handle from',
    'art.types': 'Artifact types', 'art.pick': 'Choose an artifact type', 'art.none': 'No rows', 'art.rows': '{n} rows', 'art.page': 'Page {p} of {t}', 'art.prev': 'Previous', 'art.next': 'Next', 'art.json': 'Copy as JSON',
    'cu.title': 'Chain of custody', 'cu.lede': 'Every action on this case is appended to a hash-linked log. Editing any entry breaks the chain.',
    'cu.ok': 'Hash chain verified · {n} entries', 'cu.bad': 'The chain could not be verified',
    'reg.title': 'Add evidence', 'reg.lede': 'Register a file that this machine can read. It is hashed and recorded in the custody log.',
    'reg.path': 'File path', 'reg.path-ph': 'C:\\cases\\host01\\memory.raw', 'reg.kind': 'Type', 'reg.host': 'Host ID (optional)',
    'an.title': 'Run analysis', 'an.lede': 'Extracts artifacts, builds the graph and tests hypotheses, with follow-up rounds inside the time budget.',
    'an.budget': 'Time budget (seconds)', 'an.timeout': 'Per-extractor timeout (seconds)',
    'ev.size': 'Size', 'ev.added': 'Added', 'ev.hashing': 'hashing…', 'ev.none': 'No evidence registered', 'ev.none.d': 'Add a memory image or a disk image to start.', 'ev.active': 'Selected',
    'msg.busy': 'An analysis is running. Results appear here when it finishes.', 'msg.token': 'Open the access link printed by “dfp serve” — this page has no session token.',
    'msg.started': 'Analysis started', 'msg.done': 'Analysis finished · {n} findings', 'msg.added': 'Evidence registered', 'msg.copied': 'Copied', 'msg.err': 'Something went wrong',
    'msg.noev': 'Add evidence first', 'run.failed': 'failed', 'run.skipped': 'skipped', 'aria.theme': 'Switch theme', 'aria.lang': 'Switch language',
    'msg.failures': 'Extractor failures recorded in custody log',
    'cu.hash': 'hash', 'cu.prev': 'prev',
  },
  ar: {
    'nav.overview': 'نظرة عامة', 'nav.findings': 'النتائج', 'nav.graph': 'الرسم', 'nav.artifacts': 'المصنوعات', 'nav.custody': 'الحيازة',
    'btn.analyze': 'تحليل', 'btn.register': 'إضافة دليل', 'btn.cancel': 'إلغاء', 'btn.start': 'ابدأ التحليل', 'btn.report': 'فتح التقرير',
    'btn.graph': 'عرض في الرسم', 'btn.select': 'اختيار', 'btn.copy': 'نسخ', 'btn.artifacts': 'عرض المصنوعات', 'btn.finding': 'فتح النتيجة', 'btn.clear': 'مسح',
    'job.idle': 'خامل', 'job.running': 'جارٍ التحليل', 'job.done': 'اكتمل التحليل', 'job.error': 'فشل التحليل',
    'ov.sev': 'النتائج حسب الخطورة', 'ov.top': 'الأعلى درجة', 'ov.run': 'سجل التحليل', 'ov.art': 'المصنوعات المستخرجة', 'ov.ev': 'الأدلة',
    'ov.t.none': 'لا يوجد دليل بعد', 'ov.l.none': 'أضف صورة ذاكرة أو قرص لبدء التحقيق.',
    'ov.t.ready': 'جاهز للتحليل', 'ov.l.ready': 'شغّل التحليل لاستخراج المصنوعات وبناء رسم العمليات واختبار فرضيات الهجوم.',
    'ov.t.high1': 'نتيجة واحدة عالية الخطورة', 'ov.t.high': '{n} نتائج عالية الخطورة', 'ov.t.clean': 'لا توجد نتائج عالية الخطورة',
    'ov.l.found': 'عبر {p} عملية و{e} وجهة بعيدة. افتح الرسم لترى مواضعها.',
    'kpi.proc': 'العمليات', 'kpi.end': 'الوجهات', 'kpi.find': 'النتائج', 'kpi.rel': 'العلاقات',
    'ov.nolog': 'لم يُشغَّل أي تحليل في هذه الجلسة.', 'ov.noart': 'لا توجد مصنوعات بعد. شغّل تحليلاً.', 'ov.nofind': 'لا شيء تجاوز عتبة الإبلاغ.',
    'sev.high': 'عالية', 'sev.medium': 'متوسطة', 'sev.low': 'منخفضة', 'sev.all': 'الكل',
    'ph.search-findings': 'ابحث في النتائج…', 'ph.search-graph': 'ابحث عن عملية أو PID أو عنوان…', 'ph.search-art': 'ابحث في كل صفوف هذا الجدول…',
    'fd.score': 'الدرجة', 'fd.breakdown': 'كيف حُسبت الدرجة', 'fd.chain': 'سلسلة الأدلة', 'fd.entities': 'الكيانات المعنية',
    'fd.missing': 'لم تُرصد — وجودها يرفع الثقة', 'fd.benign': 'تفسيرات بريئة محتملة', 'fd.attack': 'تقنيات ATT&CK',
    'fd.cluster': 'النتيجة نفسها على {n} كيانات', 'fd.baseline': 'تطابق خط الأساس', 'fd.prior': 'الأولي', 'fd.groups': 'مجموعات الإشارات', 'fd.synergy': 'العلاقات',
    'fd.counted': 'محسوبة', 'fd.notcounted': 'غير محسوبة · المجموعة نفسها', 'fd.pick': 'اختر نتيجة لعرض أدلتها.',
    'fd.none': 'لا توجد نتائج', 'fd.none.d': 'لا شيء تجاوز عتبة الإبلاغ، أو لم يُشغَّل تحليل بعد.',
    'fd.relations': '{n} علاقات محققة', 'fd.note': 'الدرجات ترتيب نسبي غير معيَّر وليست احتمالات.', 'fd.formula': 'الأولي {p} + المجموعات {g} + العلاقات {s}',
    'gr.3d': 'ثلاثي', 'gr.2d': 'ثنائي', 'gr.tree': 'شجرة', 'gr.rotate': 'دوران تلقائي', 'gr.fit': 'ملاءمة العرض', 'gr.threats': 'التركيز على التهديدات',
    'gr.proc': 'عملية', 'gr.end': 'وجهة بعيدة', 'gr.flag': 'مُعلَّمة بنتيجة', 'gr.parent': 'أب ← ابن', 'gr.conn': 'اتصال شبكي', 'gr.handle': 'مقبض عملية',
    'gr.empty': 'لا يوجد رسم بعد', 'gr.empty.d': 'شغّل تحليلاً لبناء رسم العمليات.', 'gr.nodes': '{n} عقدة', 'gr.edges': '{e} رابط',
    'gr.hint': 'اسحب للتدوير · مرّر للتكبير · انقر مرتين للتركيز', 'gr.hint2': 'اسحب للتحريك · مرّر للتكبير · انقر مرتين للتركيز',
    'gr.pid': 'PID', 'gr.path': 'مسار الصورة', 'gr.id': 'الكيان', 'gr.kind': 'النوع', 'gr.links': 'الروابط', 'gr.findings': 'نتائج هذا الكيان', 'gr.focus': 'كيانات هذه النتيجة',
    'rel.parent': 'الأب', 'rel.child': 'الابن', 'rel.conn': 'يتصل بـ', 'rel.handle': 'مقبض إلى', 'rel.handled': 'مقبض من',
    'art.types': 'أنواع المصنوعات', 'art.pick': 'اختر نوع المصنوعات', 'art.none': 'لا توجد صفوف', 'art.rows': '{n} صف', 'art.page': 'صفحة {p} من {t}', 'art.prev': 'السابق', 'art.next': 'التالي', 'art.json': 'نسخ كـ JSON',
    'cu.title': 'سلسلة الحيازة', 'cu.lede': 'كل إجراء على هذه القضية يُضاف إلى سجل مترابط بالتجزئة. تعديل أي مدخل يكسر السلسلة.',
    'cu.ok': 'سلسلة التجزئة سليمة · {n} مدخلاً', 'cu.bad': 'تعذّر التحقق من السلسلة',
    'reg.title': 'إضافة دليل', 'reg.lede': 'سجّل ملفاً يمكن لهذا الجهاز قراءته. سيُحسب له هاش ويُدوَّن في سجل الحيازة.',
    'reg.path': 'مسار الملف', 'reg.path-ph': 'C:\\cases\\host01\\memory.raw', 'reg.kind': 'النوع', 'reg.host': 'معرّف المضيف (اختياري)',
    'an.title': 'تشغيل التحليل', 'an.lede': 'يستخرج المصنوعات ويبني الرسم ويختبر الفرضيات، مع جولات متابعة ضمن ميزانية الوقت.',
    'an.budget': 'ميزانية الوقت (ثوانٍ)', 'an.timeout': 'مهلة كل مستخرِج (ثوانٍ)',
    'ev.size': 'الحجم', 'ev.added': 'أُضيف', 'ev.hashing': 'جارٍ حساب الهاش…', 'ev.none': 'لا يوجد دليل مسجَّل', 'ev.none.d': 'أضف صورة ذاكرة أو قرص للبدء.', 'ev.active': 'المحدد',
    'msg.busy': 'التحليل جارٍ. ستظهر النتائج هنا عند اكتماله.', 'msg.token': 'افتح رابط الوصول الذي يطبعه «dfp serve» — هذه الصفحة بلا رمز جلسة.',
    'msg.started': 'بدأ التحليل', 'msg.done': 'اكتمل التحليل · {n} نتيجة', 'msg.added': 'تم تسجيل الدليل', 'msg.copied': 'تم النسخ', 'msg.err': 'حدث خطأ',
    'msg.noev': 'أضف دليلاً أولاً', 'run.failed': 'فشل', 'run.skipped': 'تُخطّي', 'aria.theme': 'تبديل السمة', 'aria.lang': 'تبديل اللغة',
    'msg.failures': 'تم تسجيل أخطاء المستخرِجات في سجل الحيازة',
    'cu.hash': 'هاش', 'cu.prev': 'السابق',
  },
};


/* ═══════════════ strings for the "My case" page ═══════════════ */
Object.assign(I18N.en, {
  'nav.case': 'My case',
  'case.simple': 'Plain summary', 'case.expert': 'Investigator workbench',
  'case.hint.simple': 'For anyone: what the automatic analysis found, in plain words.', 'case.hint.expert': 'For investigators: every artifact extracted from the image, to examine by hand.',
  'sm.run.t': 'No analysis has been run yet', 'sm.run.d': 'Run the analysis and this page will explain, in plain words, whether the computer shows signs of an attack.', 'sm.run.b': 'Run analysis',
  'sm.v.high': 'This computer shows serious signs of an attack', 'sm.v.medium': 'This computer shows some suspicious activity', 'sm.v.low': 'Only minor oddities were found', 'sm.v.none': 'No signs of an attack were found',
  'sm.v.high.d': 'Several independent clues point the same way. Treat the computer as possibly compromised until an investigator says otherwise.',
  'sm.v.medium.d': 'Something unusual happened that could be an attack or could be normal software. It is worth a closer look.',
  'sm.v.low.d': 'The items below are usually harmless, such as odd but common software behavior. No action is urgent.',
  'sm.v.none.d': 'The automatic checks did not find anything that matches known attack behavior. This does not prove the computer is clean.',
  'sm.incomplete': 'Heads up: {n} analysis step(s) failed or ran out of time, so this result may be incomplete. An investigator can see which in the log.',
  'sm.caveat': 'This is an automatic assessment, not proof. An investigator should confirm anything important before acting on it.',
  'sm.counts': '{s} serious · {m} worth checking · {l} minor', 'sm.scope': 'Looked at {p} running programs and {e} outside network addresses in the memory image.',
  'sm.found': 'What was found', 'sm.means': 'What it means', 'sm.todo': 'What to do', 'sm.who': 'Programs involved', 'sm.why': 'Why the system thinks this', 'sm.harmless': 'It could be harmless if',
  'sm.tech': 'See technical details', 'sm.times': '{n} related alerts', 'sm.now': 'What to do now', 'sm.gloss': 'Words you may see',
  'sm.lvl.high': 'Serious', 'sm.lvl.medium': 'Worth checking', 'sm.lvl.low': 'Minor',
  'sm.conf.high': 'Strong signs', 'sm.conf.medium': 'Some signs', 'sm.conf.low': 'Weak signs',
  'sm.now.high.1': 'Disconnect the computer from the network, but do not turn it off. Turning it off erases the memory evidence.',
  'sm.now.high.2': 'Tell your security team or an investigator right away and share this page.',
  'sm.now.high.3': 'Do not log in to other accounts from this computer. Change passwords from a different, clean device.',
  'sm.now.medium.1': 'Ask an investigator to review the items marked “Worth checking”.',
  'sm.now.medium.2': 'Keep the computer as it is until they have looked, to avoid losing evidence.',
  'sm.now.low.1': 'No urgent action is needed. Mention these items to your IT team the next time you speak.',
  'sm.now.none.1': 'Nothing to do right now. If you still suspect a problem, ask an investigator to examine the artifacts by hand.',
  'g.process': ['Process', 'A program that is running on the computer right now.'], 'g.memory': ['Memory image', 'A snapshot of everything the computer was holding in memory at one moment. Much of what attackers do only exists there.'],
  'g.malware': ['Malware', 'Software written to harm, spy on, or take control of a computer.'], 'g.c2': ['Command-and-control (C2)', 'An outside server that an attacker uses to send orders to infected computers.'],
  'g.inject': ['Code injection', 'Hiding malicious code inside a normal program so it looks harmless.'], 'g.persist': ['Persistence', 'A trick that makes malware start again after every reboot.'],
  'ex.cols.smart': 'Key columns', 'ex.cols.all': 'All columns', 'ex.export': 'Export CSV', 'ex.what': 'What it is', 'ex.look': 'Look for', 'ex.related': 'Same process in other artifacts', 'ex.pivot': 'Filter by this value',
  'ex.capped': 'first {n} rows only', 'ex.openGraph': 'Open in graph', 'ex.sort': 'Sort',
  'ex.labels.friendly': 'Friendly names', 'ex.labels.raw': 'Raw names', 'ex.columns': 'Columns', 'ex.filter': 'Filter', 'ex.sortasc': 'Sort A→Z', 'ex.sortdesc': 'Sort Z→A', 'ex.apply': 'Apply', 'ex.clearall': 'Clear all',
  'ex.top': 'Most common values', 'ex.contains': 'contains', 'ex.eq': 'is', 'ex.ne': 'is not', 'ex.gt': 'greater than', 'ex.lt': 'less than', 'ex.empty': 'is empty', 'ex.notempty': 'is not empty', 'ex.value': 'value',
  'ex.from': 'Produced by', 'ex.exported': 'Exported {n} rows', 'msg.net': 'Cannot reach the DFP server. Is “dfp serve” still running?',
});
Object.assign(I18N.ar, {
  'nav.case': 'حالتي',
  'case.simple': 'ملخص مبسّط', 'case.expert': 'منصة المحقق',
  'case.hint.simple': 'للجميع: ما وجده التحليل الآلي بكلمات واضحة.', 'case.hint.expert': 'للمحققين: كل المصنوعات المستخرجة من الصورة لفحصها يدويًا.',
  'sm.run.t': 'لم يُشغَّل أي تحليل بعد', 'sm.run.d': 'شغّل التحليل وستشرح هذه الصفحة بكلمات بسيطة هل تظهر على الجهاز علامات هجوم.', 'sm.run.b': 'تشغيل التحليل',
  'sm.v.high': 'تظهر على هذا الجهاز علامات خطيرة على وجود هجوم', 'sm.v.medium': 'يظهر على هذا الجهاز نشاط مشبوه', 'sm.v.low': 'لم يُعثر إلا على ملاحظات بسيطة', 'sm.v.none': 'لم تُرصد علامات على هجوم',
  'sm.v.high.d': 'عدة دلائل مستقلة تشير إلى الاتجاه نفسه. اعتبر الجهاز مخترقًا محتملًا إلى أن يقرر محقق غير ذلك.',
  'sm.v.medium.d': 'حدث شيء غير معتاد قد يكون هجومًا وقد يكون برنامجًا عاديًا. يستحق نظرة أقرب.',
  'sm.v.low.d': 'العناصر أدناه عادةً غير ضارة، مثل سلوك غريب لكنه شائع لبعض البرامج. لا يلزم إجراء عاجل.',
  'sm.v.none.d': 'لم تجد الفحوص الآلية ما يطابق سلوك الهجمات المعروفة. وهذا لا يثبت أن الجهاز سليم.',
  'sm.incomplete': 'تنبيه: تعذّرت {n} خطوة تحليل أو انتهى وقتها، فقد تكون النتيجة غير مكتملة. يستطيع المحقق معرفة التفاصيل من السجل.',
  'sm.caveat': 'هذا تقييم آلي وليس دليلًا قاطعًا. يجب أن يؤكد محقق أي أمر مهم قبل اتخاذ إجراء بناءً عليه.',
  'sm.counts': '{s} خطيرة · {m} تستحق الفحص · {l} بسيطة', 'sm.scope': 'جرى فحص {p} برنامجًا قيد التشغيل و{e} عنوانًا شبكيًا خارجيًا في صورة الذاكرة.',
  'sm.found': 'ما الذي وُجد', 'sm.means': 'ماذا يعني ذلك', 'sm.todo': 'ماذا تفعل', 'sm.who': 'البرامج المعنية', 'sm.why': 'لماذا يعتقد النظام ذلك', 'sm.harmless': 'قد يكون غير ضار إذا',
  'sm.tech': 'عرض التفاصيل التقنية', 'sm.times': '{n} تنبيهات متصلة', 'sm.now': 'ماذا تفعل الآن', 'sm.gloss': 'كلمات قد تراها',
  'sm.lvl.high': 'خطير', 'sm.lvl.medium': 'يستحق الفحص', 'sm.lvl.low': 'بسيط',
  'sm.conf.high': 'علامات قوية', 'sm.conf.medium': 'بعض العلامات', 'sm.conf.low': 'علامات ضعيفة',
  'sm.now.high.1': 'افصل الجهاز عن الشبكة لكن لا تطفئه. إطفاؤه يمحو أدلة الذاكرة.',
  'sm.now.high.2': 'أبلغ فريق الأمن أو محققًا فورًا وشاركه هذه الصفحة.',
  'sm.now.high.3': 'لا تسجّل الدخول إلى حسابات أخرى من هذا الجهاز. غيّر كلمات المرور من جهاز آخر نظيف.',
  'sm.now.medium.1': 'اطلب من محقق مراجعة العناصر المصنّفة «يستحق الفحص».',
  'sm.now.medium.2': 'أبقِ الجهاز كما هو حتى ينظروا فيه، كي لا تضيع الأدلة.',
  'sm.now.low.1': 'لا حاجة لإجراء عاجل. اذكر هذه العناصر لفريق تقنية المعلومات في أقرب فرصة.',
  'sm.now.none.1': 'لا شيء مطلوب الآن. وإن بقي لديك شك فاطلب من محقق فحص المصنوعات يدويًا.',
  'g.process': ['العملية (Process)', 'برنامج يعمل على الجهاز في هذه اللحظة.'], 'g.memory': ['صورة الذاكرة', 'لقطة لكل ما كان الجهاز يحمله في الذاكرة في لحظة واحدة. كثير مما يفعله المهاجمون لا يوجد إلا فيها.'],
  'g.malware': ['البرمجية الخبيثة', 'برنامج كُتب للإضرار بالجهاز أو التجسس عليه أو السيطرة عليه.'], 'g.c2': ['خادم القيادة والتحكم (C2)', 'خادم خارجي يستخدمه المهاجم لإرسال الأوامر إلى الأجهزة المصابة.'],
  'g.inject': ['حقن الشيفرة', 'إخفاء شيفرة خبيثة داخل برنامج عادي ليبدو غير ضار.'], 'g.persist': ['الاستمرارية', 'حيلة تجعل البرمجية الخبيثة تعمل من جديد بعد كل إعادة تشغيل.'],
  'ex.cols.smart': 'الأعمدة الأساسية', 'ex.cols.all': 'كل الأعمدة', 'ex.export': 'تصدير CSV', 'ex.what': 'ما هذا', 'ex.look': 'ما الذي تبحث عنه', 'ex.related': 'العملية نفسها في مصنوعات أخرى', 'ex.pivot': 'تصفية بهذه القيمة',
  'ex.capped': 'أول {n} صف فقط', 'ex.openGraph': 'فتح في الرسم', 'ex.sort': 'فرز',
  'ex.labels.friendly': 'أسماء مبسّطة', 'ex.labels.raw': 'الأسماء الأصلية', 'ex.columns': 'الأعمدة', 'ex.filter': 'تصفية', 'ex.sortasc': 'فرز تصاعدي', 'ex.sortdesc': 'فرز تنازلي', 'ex.apply': 'تطبيق', 'ex.clearall': 'مسح الكل',
  'ex.top': 'القيم الأكثر تكرارًا', 'ex.contains': 'يحتوي', 'ex.eq': 'يساوي', 'ex.ne': 'لا يساوي', 'ex.gt': 'أكبر من', 'ex.lt': 'أصغر من', 'ex.empty': 'فارغ', 'ex.notempty': 'غير فارغ', 'ex.value': 'القيمة',
  'ex.from': 'أنتجه', 'ex.exported': 'تم تصدير {n} صف', 'msg.net': 'تعذّر الوصول إلى خادم DFP. هل ما زال «dfp serve» يعمل؟',
});

/* plain-language explanation per attack category (matched on the hypothesis id) */
const CATS = [
  ['ransom', /ransom/], ['exfil', /exfil|collection/], ['cred', /credential|lsass|harvest/], ['priv', /privilege/], ['inject', /inject/],
  ['hollow', /hollow|ghost|doppel/], ['persist', /persist/], ['lateral', /lateral|wmi/], ['remote', /remote_/], ['phish', /phish|document_app|double_ext|lure/],
  ['evade', /defense|masquerad|typosquat|lineage|duplicate|disguised|svchost/], ['hidden', /hidden|rootkit/], ['fileless', /fileless|lolbin/],
  ['discover', /discovery/], ['full', /full|apt|suspicious_process/],
];
const CAT_TEXT = {
  en: {
    ransom: ['Signs of ransomware', 'A program looks like it is locking or encrypting files and may be trying to stop recovery, a typical ransomware pattern.', 'Disconnect the computer now, keep it powered on, and call your security team. Do not pay or contact anyone before an expert advises.'],
    exfil: ['Data may be leaving the computer', 'Files were gathered and a program sent a lot of data to an outside address, which is how stolen data leaves.', 'Find out what data was on this computer and tell your security team so they can check what left.'],
    cred: ['Someone may be stealing passwords', 'A program tried to read the part of Windows that holds logged-in users’ passwords, in a way normal software rarely does.', 'Treat passwords used on this computer as exposed. Change them from a different, clean device.'],
    priv: ['A program tried to gain extra power', 'A program appears to be borrowing the rights of a more powerful account, which attackers do to take full control.', 'Have an investigator check which accounts were used on this computer.'],
    inject: ['Hidden code inside a normal program', 'Unknown code was placed inside a legitimate program’s memory, often paired with contact to an outside server. Attackers do this to hide.', 'Do not trust the programs listed below. Ask an investigator to confirm and remove them.'],
    hollow: ['A program that is not what it claims', 'A running program’s real content was replaced, so the name on screen hides something else.', 'Ask an investigator to examine the listed programs before the computer is used again.'],
    persist: ['Something is set to start again after reboot', 'A program was configured to launch automatically every time the computer starts, so it would survive a restart.', 'Have it reviewed. If it is unknown, it should be removed by an investigator, not by hand.'],
    lateral: ['Possible spread to other computers', 'The computer used remote-management features to reach other machines, which is how an attack spreads across a network.', 'Check the other computers it contacted, and warn your security team.'],
    remote: ['Remote access from outside', 'Software that lets someone control the computer from elsewhere appears to be active.', 'Confirm whether you or IT set this up. If not, disconnect the computer and report it.'],
    phish: ['A document or file that behaves like a trap', 'A document program started a command tool, or a file pretended to be a document, typical of phishing e-mails.', 'Find out which e-mail or download brought it in and warn the people who received it.'],
    evade: ['A program is pretending to be a Windows program', 'Some programs use the name of a trusted Windows component, or run from the wrong place or parent, to avoid suspicion.', 'Ask IT whether this software is expected. If not, have it checked.'],
    hidden: ['A program is trying to stay invisible', 'A program shows up in some system views but not others, a sign of hiding techniques.', 'Ask an investigator to examine it. Hidden programs are rarely innocent.'],
    fileless: ['Attack that leaves no file on disk', 'Built-in Windows tools such as PowerShell were used in a way that attackers use to avoid antivirus.', 'Ask an investigator to review the commands that were run.'],
    discover: ['Someone may be exploring the network', 'Programs ran commands that map the computer and its network, which attackers do before moving further.', 'Check whether this was normal admin work. If not, report it.'],
    full: ['Several stages of an attack in one place', 'Many separate clues line up like the steps of a real intrusion: entry, running code, staying, and contacting outside servers.', 'Treat as a real incident. Disconnect, keep it on, and call your security team.'],
    other: ['Unusual behavior', 'The system noticed behavior that matches a known attacker technique.', 'Ask an investigator to look at the technical details.'],
  },
  ar: {
    ransom: ['علامات على برنامج فدية', 'يبدو أن برنامجًا يقفل الملفات أو يشفّرها وقد يحاول منع الاسترداد، وهذا نمط برامج الفدية المعتاد.', 'افصل الجهاز عن الشبكة الآن وأبقه شغّالًا واتصل بفريق الأمن. لا تدفع ولا تتواصل مع أحد قبل نصيحة خبير.'],
    exfil: ['قد تكون بيانات تخرج من الجهاز', 'جُمعت ملفات وأرسل برنامج كمية كبيرة من البيانات إلى عنوان خارجي، وهكذا تُسرق البيانات.', 'اعرف ما البيانات الموجودة على الجهاز وأبلغ فريق الأمن ليتحققوا مما خرج.'],
    cred: ['قد يكون أحدهم يسرق كلمات المرور', 'حاول برنامج قراءة الجزء من ويندوز الذي يحفظ كلمات مرور المستخدمين المسجلين، بطريقة نادرًا ما تستخدمها البرامج العادية.', 'اعتبر كلمات المرور المستخدمة على هذا الجهاز مكشوفة وغيّرها من جهاز آخر نظيف.'],
    priv: ['حاول برنامج الحصول على صلاحيات أعلى', 'يبدو أن برنامجًا يستعير صلاحيات حساب أقوى، وهذا ما يفعله المهاجمون للسيطرة الكاملة.', 'اطلب من محقق فحص الحسابات التي استُخدمت على هذا الجهاز.'],
    inject: ['شيفرة مخفية داخل برنامج عادي', 'وُضعت شيفرة مجهولة في ذاكرة برنامج سليم، غالبًا مع اتصال بخادم خارجي. يفعل المهاجمون ذلك للاختباء.', 'لا تثق بالبرامج المذكورة أدناه واطلب من محقق التأكد منها وإزالتها.'],
    hollow: ['برنامج ليس كما يدّعي', 'استُبدل المحتوى الحقيقي لبرنامج قيد التشغيل، فصار الاسم الظاهر يخفي شيئًا آخر.', 'اطلب من محقق فحص البرامج المذكورة قبل استخدام الجهاز من جديد.'],
    persist: ['شيء مضبوط ليعمل بعد إعادة التشغيل', 'ضُبط برنامج ليبدأ تلقائيًا كلما شُغّل الجهاز، ليبقى حيًا بعد إعادة التشغيل.', 'يجب مراجعته. إن كان مجهولًا فليزله محقق ولا تزله يدويًا.'],
    lateral: ['احتمال الانتشار إلى أجهزة أخرى', 'استخدم الجهاز ميزات الإدارة عن بُعد للوصول إلى أجهزة أخرى، وهكذا ينتشر الهجوم في الشبكة.', 'افحص الأجهزة الأخرى التي اتصل بها وحذّر فريق الأمن.'],
    remote: ['وصول عن بُعد من الخارج', 'يبدو أن برنامجًا يسمح لأحدهم بالتحكم بالجهاز من مكان آخر يعمل الآن.', 'تأكد هل أعددته أنت أو قسم تقنية المعلومات. وإلا فافصل الجهاز وأبلغ.'],
    phish: ['مستند أو ملف يتصرف كفخ', 'شغّل برنامج مستندات أداة أوامر، أو تنكّر ملف في هيئة مستند، وهذا نمط رسائل التصيّد.', 'اعرف أي رسالة أو تنزيل أدخله وحذّر من وصلتهم.'],
    evade: ['برنامج يتنكر في هيئة برنامج ويندوز', 'بعض البرامج تستخدم اسم مكوّن موثوق من ويندوز أو تعمل من مكان أو أب غير صحيح لتتفادى الشبهة.', 'اسأل قسم تقنية المعلومات هل هذا البرنامج متوقع. وإلا فاطلب فحصه.'],
    hidden: ['برنامج يحاول أن يبقى غير مرئي', 'يظهر برنامج في بعض عروض النظام ولا يظهر في غيرها، وهذه علامة على تقنيات الإخفاء.', 'اطلب من محقق فحصه. البرامج المخفية نادرًا ما تكون بريئة.'],
    fileless: ['هجوم لا يترك ملفًا على القرص', 'استُخدمت أدوات ويندوز المدمجة مثل PowerShell بطريقة يستعملها المهاجمون لتفادي مضاد الفيروسات.', 'اطلب من محقق مراجعة الأوامر التي نُفّذت.'],
    discover: ['قد يكون أحدهم يستكشف الشبكة', 'نفّذت برامج أوامر ترسم خريطة للجهاز وشبكته، وهذا ما يفعله المهاجمون قبل التقدم أكثر.', 'تحقق هل كان عملًا إداريًا معتادًا. وإلا فأبلغ.'],
    full: ['عدة مراحل من هجوم في مكان واحد', 'عدة دلائل منفصلة تتسق كخطوات اقتحام حقيقي: الدخول وتشغيل الشيفرة والبقاء والاتصال بخوادم خارجية.', 'تعامل معه كحادث حقيقي: افصل الجهاز وأبقه شغّالًا واتصل بفريق الأمن.'],
    other: ['سلوك غير معتاد', 'لاحظ النظام سلوكًا يطابق أسلوب مهاجم معروف.', 'اطلب من محقق مراجعة التفاصيل التقنية.'],
  },
};
const catOf = (hid) => { const id = String(hid || '').toLowerCase(); for (const [k, re] of CATS) if (re.test(id)) return k; return 'other'; };

/* what each artifact type is, and what an investigator should look for: [what, look] */
const ART_HINT = {
  en: {
    service: ['Windows services registered on the machine, with the program and DLL each one runs.', 'Binaries in user-writable folders, a ServiceDll outside System32, unquoted paths with spaces.'],
    loaded_module: ['DLLs loaded into each process (not the kernel module list).', 'System processes loading libraries from Users, Temp or Downloads; core DLL names loaded from the wrong folder.'],
    process: ['Every process found in memory, with parent, path, command line and start time.', 'Wrong parent for a system process, odd paths (Users, Temp, Public), long encoded command lines.'],
    connection: ['Network connections and listening ports owned by processes.', 'Unexpected outbound addresses, unusual ports, processes that should never use the network.'],
    handle: ['Open handles: what each process holds open (files, keys, other processes).', 'Handles to lsass.exe or to unrelated processes with high access rights.'],
    memory_region: ['Memory regions of processes with their protection flags.', 'Private regions that are both writable and executable (RWX).'],
    scan_hit: ['Pattern (YARA) matches found while scanning memory.', 'Which rule matched, and in which process. Confirm by reading the surrounding bytes.'],
    malfind_hit: ['Regions Volatility flags as possible injected code.', 'Executable private memory starting with an MZ header or shellcode, outside any mapped file.'],
    hollow_process: ['Processes whose in-memory image no longer matches the file on disk.', 'Different image base or content from the path shown. Classic process hollowing.'],
    suspicious_thread: ['Threads whose start address is not inside a known module.', 'Start addresses in private memory, especially inside system processes.'],
    process_visibility: ['Whether each process appears in pslist, psscan, csrss and thread scans.', 'A process visible to some views but missing from others may be hidden.'],
    ghost_process: ['Processes whose backing file was deleted or changed (process ghosting).', 'Running programs with no file behind them.'],
    registry_key: ['Registry keys recovered from memory.', 'Run, RunOnce, services and Image File Execution Options entries pointing to odd paths.'],
    scheduled_task: ['Scheduled tasks found in memory.', 'Tasks launching from user-writable folders or running scripts at logon.'],
    kernel_driver: ['Loaded kernel drivers.', 'Unsigned or recently added drivers, drivers loaded from odd paths.'],
    ssdt_hook: ['System call table entries that point outside the kernel.', 'Any hook is suspicious; rootkits redirect system calls this way.'],
    system_callback: ['Kernel callbacks registered by drivers.', 'Callbacks belonging to unknown drivers, which can spy on process or file activity.'],
    kernel_module: ['Kernel modules from module lists.', 'Modules present in one list but not another, or with odd names or paths.'],
    userassist: ['Programs the user launched from the shell, with run counts and times.', 'Execution of tools that match the incident timeline.'],
    shimcache: ['Application compatibility cache: programs that existed or ran on the system.', 'Executables from odd paths even if they are no longer on disk.'],
    envars: ['Environment variables of each process.', 'Altered PATH entries, odd temp directories, injected variables.'],
    process_privileges: ['Privileges held by each process.', 'SeDebugPrivilege or SeImpersonatePrivilege enabled in a process that should not need it.'],
    kernel_timer: ['Kernel timers and their callbacks.', 'Timers pointing into unknown or hidden modules.'],
  },
  ar: {
    service: ['خدمات ويندوز المسجّلة على الجهاز مع البرنامج والمكتبة التي تشغّلها كل خدمة.', 'ملفات تنفيذية في مجلدات قابلة للكتابة، أو ServiceDll خارج System32، أو مسارات غير مقتبسة فيها مسافات.'],
    loaded_module: ['المكتبات (DLL) المحمّلة داخل كل عملية، وليست قائمة وحدات النواة.', 'عمليات نظام تحمّل مكتبات من Users أو Temp أو Downloads، وأسماء مكتبات أساسية محمّلة من مجلد خاطئ.'],
    process: ['كل عملية وُجدت في الذاكرة مع الأب والمسار وسطر الأوامر ووقت البدء.', 'أب غير صحيح لعملية نظام، ومسارات غريبة (Users وTemp وPublic)، وأسطر أوامر طويلة مشفّرة.'],
    connection: ['الاتصالات الشبكية والمنافذ المفتوحة التي تملكها العمليات.', 'عناوين خارجية غير متوقعة، ومنافذ غير معتادة، وعمليات لا يفترض أن تستخدم الشبكة.'],
    handle: ['المقابض المفتوحة: ما تحتفظ به كل عملية (ملفات ومفاتيح وعمليات أخرى).', 'مقابض إلى lsass.exe أو إلى عمليات غير مرتبطة بصلاحيات وصول عالية.'],
    memory_region: ['مناطق ذاكرة العمليات مع أعلام الحماية.', 'مناطق خاصة قابلة للكتابة والتنفيذ معًا (RWX).'],
    scan_hit: ['مطابقات أنماط (YARA) عند مسح الذاكرة.', 'أي قاعدة طابقت وفي أي عملية. تأكد بقراءة البايتات المحيطة.'],
    malfind_hit: ['مناطق يعدّها Volatility شيفرة محقونة محتملة.', 'ذاكرة خاصة قابلة للتنفيذ تبدأ برأس MZ أو شيفرة صدفية خارج أي ملف مُحمَّل.'],
    hollow_process: ['عمليات لم تعد صورتها في الذاكرة تطابق الملف على القرص.', 'قاعدة صورة أو محتوى مختلف عن المسار الظاهر. هذا تفريغ العمليات الكلاسيكي.'],
    suspicious_thread: ['خيوط يقع عنوان بدايتها خارج أي وحدة معروفة.', 'عناوين بداية في ذاكرة خاصة، خصوصًا داخل عمليات النظام.'],
    process_visibility: ['هل تظهر كل عملية في pslist وpsscan وcsrss وفحص الخيوط.', 'عملية ظاهرة في بعض العروض وغائبة عن غيرها قد تكون مخفية.'],
    ghost_process: ['عمليات حُذف ملفها الداعم أو تغيّر (شبحنة العمليات).', 'برامج تعمل دون ملف خلفها.'],
    registry_key: ['مفاتيح سجل مستعادة من الذاكرة.', 'مداخل Run وRunOnce والخدمات وImage File Execution Options التي تشير إلى مسارات غريبة.'],
    scheduled_task: ['مهام مجدولة وُجدت في الذاكرة.', 'مهام تبدأ من مجلدات قابلة للكتابة أو تشغّل سكربتات عند الدخول.'],
    kernel_driver: ['مشغّلات النواة المحمّلة.', 'مشغّلات غير موقّعة أو مضافة حديثًا أو محمّلة من مسارات غريبة.'],
    ssdt_hook: ['مداخل جدول استدعاءات النظام التي تشير خارج النواة.', 'أي تعليق (hook) مشبوه؛ تحوّل الجذور الخفية الاستدعاءات بهذه الطريقة.'],
    system_callback: ['ردود نداء النواة التي سجّلتها المشغّلات.', 'ردود نداء تعود لمشغّلات مجهولة قد تتجسس على نشاط العمليات والملفات.'],
    kernel_module: ['وحدات النواة من قوائم الوحدات.', 'وحدات موجودة في قائمة وغائبة عن أخرى، أو بأسماء ومسارات غريبة.'],
    userassist: ['البرامج التي شغّلها المستخدم من الصدفة مع عدد مرات التشغيل وأوقاته.', 'تشغيل أدوات تتوافق مع الجدول الزمني للحادثة.'],
    shimcache: ['ذاكرة التوافق: برامج وُجدت أو شُغّلت على النظام.', 'ملفات تنفيذية من مسارات غريبة حتى لو لم تعد على القرص.'],
    envars: ['متغيرات البيئة لكل عملية.', 'تعديلات على PATH ومجلدات مؤقتة غريبة ومتغيرات محقونة.'],
    process_privileges: ['الامتيازات التي تحملها كل عملية.', 'تفعيل SeDebugPrivilege أو SeImpersonatePrivilege في عملية لا تحتاجه.'],
    kernel_timer: ['مؤقتات النواة وردود ندائها.', 'مؤقتات تشير إلى وحدات مجهولة أو مخفية.'],
  },
};


/* ═══════════════ strings for the attack-story page ═══════════════ */
Object.assign(I18N.en, {
  'nav.story': 'Attack story', 'story.inc': 'Incidents', 'story.time': 'Full timeline',
  'story.hint.inc': 'Findings, weak signals and process relationships joined into one story per operation.', 'story.hint.time': 'Every timestamp the memory image contains, in one list.',
  'ph.search-tl': 'Search the timeline…',
  'st.none': 'No incidents', 'st.none.d': 'Nothing was linked into a multi-step operation. Single findings are still listed under Findings.',
  'st.title': 'Multi-stage intrusion: {s}', 'st.stages': 'Attack stages covered', 'st.what': 'What happened, in order', 'st.parts': 'How the score is built',
  'st.sum': '{p} processes · {f} findings · {s} signals · {x} cross-signal patterns', 'st.noparts': 'none',
  'st.p.findings': 'Strongest findings', 'st.p.evidence': 'Independent evidence', 'st.p.breadth': 'Stage breadth', 'st.p.spread': 'Processes involved',
  'st.started': 'started', 'st.seen': 'observed', 'st.pattern': 'pattern across signals', 'st.entities': 'Involved', 'st.findings': 'Related findings', 'st.time.none': 'no time in the image',
  'st.span': 'Spans {a} → {b}', 'st.explain': 'These items were joined because they are related in the process tree, share an outside address, or hold handles to each other. No single item proves an attack; together they form one operation.',
  'tl.all': 'All', 'tl.flagged': 'Only flagged', 'tl.rows': '{n} events', 'tl.none': 'No timestamps match.', 'tl.process_start': 'Process start', 'tl.program_run': 'Program run', 'tl.file_seen': 'File seen', 'tl.module_timestamp': 'Module time',
  'sm.story': 'The attack story', 'sm.story.d': 'Many small clues were connected into one operation.', 'sm.story.open': 'See the full story',
  'ta.initial-access': 'Initial access', 'ta.execution': 'Execution', 'ta.persistence': 'Persistence', 'ta.privilege-escalation': 'Privilege escalation', 'ta.defense-evasion': 'Defense evasion', 'ta.credential-access': 'Credential access',
  'ta.discovery': 'Discovery', 'ta.lateral-movement': 'Lateral movement', 'ta.collection': 'Collection', 'ta.command-and-control': 'Command & control', 'ta.exfiltration': 'Exfiltration', 'ta.impact': 'Impact',
});
Object.assign(I18N.ar, {
  'nav.story': 'قصة الهجوم', 'story.inc': 'الحوادث', 'story.time': 'الخط الزمني الكامل',
  'story.hint.inc': 'نتائج وإشارات ضعيفة وعلاقات عمليات مجمّعة في قصة واحدة لكل عملية هجوم.', 'story.hint.time': 'كل ختم زمني في صورة الذاكرة في قائمة واحدة.',
  'ph.search-tl': 'ابحث في الخط الزمني…',
  'st.none': 'لا توجد حوادث', 'st.none.d': 'لم يُربط شيء في عملية متعددة الخطوات. النتائج المفردة تبقى في صفحة النتائج.',
  'st.title': 'اقتحام متعدد المراحل: {s}', 'st.stages': 'مراحل الهجوم المغطاة', 'st.what': 'ما حدث بالترتيب', 'st.parts': 'كيف حُسبت الدرجة',
  'st.sum': '{p} عملية · {f} نتيجة · {s} إشارة · {x} نمط عبر الإشارات', 'st.noparts': 'لا شيء',
  'st.p.findings': 'أقوى النتائج', 'st.p.evidence': 'الأدلة المستقلة', 'st.p.breadth': 'اتساع المراحل', 'st.p.spread': 'العمليات المشاركة',
  'st.started': 'بدأت', 'st.seen': 'رُصد', 'st.pattern': 'نمط عبر الإشارات', 'st.entities': 'المشاركون', 'st.findings': 'نتائج متصلة', 'st.time.none': 'لا وقت في الصورة',
  'st.span': 'يمتد من {a} إلى {b}', 'st.explain': 'رُبطت هذه العناصر لأنها مترابطة في شجرة العمليات، أو تشترك في عنوان خارجي، أو تمسك مقابض بعضها. لا عنصر واحد يثبت الهجوم، لكنها معًا عملية واحدة.',
  'tl.all': 'الكل', 'tl.flagged': 'المعلَّمة فقط', 'tl.rows': '{n} حدث', 'tl.none': 'لا توجد أختام زمنية مطابقة.', 'tl.process_start': 'بدء عملية', 'tl.program_run': 'تشغيل برنامج', 'tl.file_seen': 'ملف مرصود', 'tl.module_timestamp': 'زمن وحدة',
  'sm.story': 'قصة الهجوم', 'sm.story.d': 'رُبطت دلائل صغيرة كثيرة في عملية واحدة.', 'sm.story.open': 'عرض القصة كاملة',
  'ta.initial-access': 'الوصول الأولي', 'ta.execution': 'التنفيذ', 'ta.persistence': 'الاستمرارية', 'ta.privilege-escalation': 'رفع الصلاحيات', 'ta.defense-evasion': 'تفادي الدفاعات', 'ta.credential-access': 'سرقة بيانات الدخول',
  'ta.discovery': 'الاستكشاف', 'ta.lateral-movement': 'التحرك الجانبي', 'ta.collection': 'الجمع', 'ta.command-and-control': 'القيادة والتحكم', 'ta.exfiltration': 'تسريب البيانات', 'ta.impact': 'التأثير',
});
const TACTICS = ['initial-access', 'execution', 'persistence', 'privilege-escalation', 'defense-evasion', 'credential-access', 'discovery', 'lateral-movement', 'collection', 'command-and-control', 'exfiltration', 'impact'];

/* ═══════════════ tiny toolkit ═══════════════ */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const nf = new Intl.NumberFormat('en');
const SEV_RANK = { high: 3, medium: 2, low: 1 };

function store(k, v) { try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch { return null; } }
function sstore(k, v) { try { if (v === undefined) return sessionStorage.getItem(k); sessionStorage.setItem(k, v); } catch { return null; } }

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  const add = (x) => {
    if (x == null || x === false) return;
    if (Array.isArray(x)) x.forEach(add);
    else el.append(x instanceof Node ? x : document.createTextNode(String(x)));
  };
  kids.forEach(add);
  return el;
}

const ICONS = {
  overview: [['rect', 3, 3, 7, 9, 2], ['rect', 14, 3, 7, 5, 2], ['rect', 14, 12, 7, 9, 2], ['rect', 3, 16, 7, 5, 2]],
  findings: [['path', 'M12 3l7.5 3v5.2c0 4.7-3.2 8.2-7.5 9.8-4.3-1.6-7.5-5.1-7.5-9.8V6L12 3z'], ['line', 12, 8.5, 12, 12.5], ['line', 12, 15.6, 12, 15.7]],
  graph: [['circle', 6, 6.5, 2.6], ['circle', 18, 8, 2.6], ['circle', 10.5, 18, 2.6], ['line', 8.5, 6.8, 15.4, 7.7], ['line', 7.2, 8.8, 9.4, 15.6], ['line', 16.8, 10.3, 12.2, 16]],
  story: [['line', 4, 6, 20, 6], ['line', 4, 12, 14, 12], ['line', 4, 18, 18, 18], ['circle', 18, 12, 2]],
  case: [['rect', 3, 7, 18, 13, 2.5], ['path', 'M9 7V5.5A1.5 1.5 0 0 1 10.5 4h3A1.5 1.5 0 0 1 15 5.5V7'], ['line', 3, 13, 21, 13]],
  artifacts: [['path', 'M12 3.5l8.5 4.7-8.5 4.7-8.5-4.7L12 3.5z'], ['path', 'M3.5 12.5l8.5 4.7 8.5-4.7'], ['path', 'M3.5 16.8l8.5 4.7 8.5-4.7']],
  custody: [['path', 'M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1'], ['path', 'M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1']],
  sun: [['circle', 12, 12, 4], ['line', 12, 2.5, 12, 4.5], ['line', 12, 19.5, 12, 21.5], ['line', 2.5, 12, 4.5, 12], ['line', 19.5, 12, 21.5, 12], ['line', 5.3, 5.3, 6.7, 6.7], ['line', 17.3, 17.3, 18.7, 18.7], ['line', 5.3, 18.7, 6.7, 17.3], ['line', 17.3, 6.7, 18.7, 5.3]],
  moon: [['path', 'M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5z']],
  plus: [['line', 12, 5, 12, 19], ['line', 5, 12, 19, 12]],
  play: [['path', 'M7.5 4.8v14.4L19 12 7.5 4.8z']],
  search: [['circle', 11, 11, 6.5], ['line', 16, 16, 20.5, 20.5]],
  close: [['line', 6, 6, 18, 18], ['line', 18, 6, 6, 18]],
  copy: [['rect', 9, 9, 11, 11, 2], ['path', 'M5 15V6a2 2 0 0 1 2-2h8']],
  chip: [['rect', 6.5, 6.5, 11, 11, 2.5], ['line', 9.5, 3, 9.5, 6.5], ['line', 14.5, 3, 14.5, 6.5], ['line', 9.5, 17.5, 9.5, 21], ['line', 14.5, 17.5, 14.5, 21], ['line', 3, 9.5, 6.5, 9.5], ['line', 3, 14.5, 6.5, 14.5], ['line', 17.5, 9.5, 21, 9.5], ['line', 17.5, 14.5, 21, 14.5]],
  cube: [['path', 'M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z'], ['path', 'M12 12l8-4.5M12 12v9M12 12L4 7.5']],
  plane: [['rect', 4, 5, 16, 14, 2.5], ['circle', 9, 10, 1.4], ['circle', 15.2, 14.2, 1.4], ['line', 10.1, 10.8, 14.1, 13.4]],
  tree: [['line', 6, 5, 6, 19], ['line', 6, 6, 12, 6], ['line', 6, 12, 12, 12], ['line', 6, 18, 12, 18], ['circle', 15, 6, 2], ['circle', 15, 12, 2], ['circle', 15, 18, 2]],
  rotate: [['path', 'M20 12a8 8 0 1 1-2.4-5.7'], ['path', 'M20 4v4.5h-4.5']],
  fit: [['path', 'M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5']],
  target: [['circle', 12, 12, 7.5], ['circle', 12, 12, 2.5], ['line', 12, 2, 12, 5], ['line', 12, 19, 12, 22], ['line', 2, 12, 5, 12], ['line', 19, 12, 22, 12]],
  verified: [['path', 'M12 3l7.5 3v5.2c0 4.7-3.2 8.2-7.5 9.8-4.3-1.6-7.5-5.1-7.5-9.8V6L12 3z'], ['path', 'M8.5 12l2.5 2.5 4.5-5']],
  alert: [['path', 'M12 4l9 16H3L12 4z'], ['line', 12, 10, 12, 14], ['line', 12, 17, 12, 17.1]],
  external: [['path', 'M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5']],
};
const SVGNS = 'http://www.w3.org/2000/svg';
function icon(name) {
  const svg = document.createElementNS(SVGNS, 'svg');
  for (const [k, v] of Object.entries({ viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.7', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' })) svg.setAttribute(k, v);
  for (const [tag, ...a] of ICONS[name] || []) {
    const el = document.createElementNS(SVGNS, tag);
    const names = { path: ['d'], circle: ['cx', 'cy', 'r'], line: ['x1', 'y1', 'x2', 'y2'], rect: ['x', 'y', 'width', 'height', 'rx'] }[tag];
    names.forEach((n, i) => { if (a[i] != null) el.setAttribute(n, a[i]); });
    svg.append(el);
  }
  return svg;
}
function brandMark() {
  const svg = icon('graph');
  svg.setAttribute('viewBox', '0 0 40 40');
  svg.replaceChildren();
  const mk = (tag, o) => { const e = document.createElementNS(SVGNS, tag); for (const [k, v] of Object.entries(o)) e.setAttribute(k, v); svg.append(e); };
  mk('circle', { cx: 20, cy: 20, r: 17, 'stroke-width': 1.6, opacity: 0.45 });
  mk('line', { x1: 12, y1: 24, x2: 21, y2: 13, 'stroke-width': 1.6 });
  mk('line', { x1: 21, y1: 13, x2: 29, y2: 25, 'stroke-width': 1.6 });
  mk('line', { x1: 12, y1: 24, x2: 29, y2: 25, 'stroke-width': 1.6, opacity: 0.5 });
  for (const [cx, cy, r] of [[12, 24, 3.2], [21, 13, 3.6], [29, 25, 3.2]]) mk('circle', { cx, cy, r, fill: 'currentColor', stroke: 'none' });
  svg.setAttribute('class', 'brand-svg');
  return svg;
}

/* ═══════════════ state ═══════════════ */
const S = {
  lang: store('dfp.lang') || 'en', theme: store('dfp.theme') || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'),
  view: 'overview', meta: null, evs: [], ev: null,
  job: { status: 'idle', progress: [] }, cache: new Map(),
  sev: 'all', fq: '', fsel: null, caseTab: store('dfp.tab') || 'simple', story: { tab: 'inc', sel: null, tl: { q: '', kind: '', flagged: false, offset: 0, limit: 200 } },
  art: { kind: null, limit: 50, offset: 0, rows: [], total: 0, q: '', sel: null, sortKey: null, sortDir: 1, filters: [], hidden: null, friendly: true, tables: [] },
  gmode: '3d', gThreats: false, gHidden: new Set(), pendingFocus: null,
};
const VIEWS = ['overview', 'case', 'story', 'findings', 'graph', 'custody'];
let gv = null, miniGV = null;

const t = (k, v) => {
  let s = (I18N[S.lang] && I18N[S.lang][k]) ?? I18N.en[k] ?? k;
  if (v) for (const [a, b] of Object.entries(v)) s = s.replace('{' + a + '}', b);
  return s;
};
const locale = () => (S.lang === 'ar' ? 'ar-u-nu-latn' : 'en-GB');
const fmtTime = (iso) => { const d = new Date(iso); return Number.isNaN(+d) ? String(iso ?? '') : d.toLocaleString(locale(), { dateStyle: 'medium', timeStyle: 'medium' }); };
const fmtSize = (b) => { if (!Number.isFinite(b)) return '—'; const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; } return (i ? b.toFixed(b < 10 ? 1 : 0) : b) + ' ' + u[i]; };
const base = (p) => String(p || '').split(/[\\/]/).filter(Boolean).pop() || String(p || '');
const sevOf = (s) => (SEV_RANK[s] ? s : 'low');

/* ═══════════════ api ═══════════════ */
const params = new URLSearchParams(location.hash.slice(1));
const token = params.get('t') || sstore('dfp.token') || '';
if (params.get('t')) sstore('dfp.token', token);
history.replaceState(null, '', location.pathname);

class ApiError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
async function api(path, opts = {}) {
  let r;
  try { r = await fetch('/api' + path, { ...opts, headers: { 'X-DFP-Token': token, 'Content-Type': 'application/json', ...(opts.headers || {}) } }); }
  catch (e) { if (e.name === 'AbortError') throw e; throw new ApiError(0, t('msg.net')); }
  if (!r.ok) {
    if (r.status === 401) banner(t('msg.token'), true);
    const body = await r.json().catch(() => ({}));
    throw new ApiError(r.status, body.detail || r.statusText);
  }
  return (r.headers.get('content-type') || '').includes('application/json') ? r.json() : r.text();
}
function banner(text, isErr) {
  const b = $('#banner');
  b.textContent = text || '';
  b.classList.toggle('hidden', !text);
  b.classList.toggle('is-error', !!isErr);
}
function toast(msg, isErr) {
  const el = h('div', { class: 'toast' + (isErr ? ' is-error' : ''), role: 'status' }, msg);
  $('#toasts').append(el);
  setTimeout(() => el.remove(), 4200);
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast(t('msg.copied')); } catch { toast(t('msg.err'), true); }
}

/* data cache (per evidence; dropped when an analysis finishes) */
function entry(key) { if (!S.cache.has(key)) S.cache.set(key, { rev: 0 }); return S.cache.get(key); }
function cached(key, name, loader) {
  const e = entry(key);
  if (!e[name]) {
    e[name] = loader().catch((err) => { delete e[name]; throw err; });
  }
  return e[name];
}
const getFindings = (k) => cached(k, 'findings', () => api(`/evidence/${k}/findings`));
const getGraph = (k) => cached(k, 'graph', () => api(`/evidence/${k}/graph`));
const getTypes = (k) => cached(k, 'types', () => api(`/evidence/${k}/tables`).then((ts) => ts.map((x) => ({ artifact_type: x.artifact_type, n: x.rows }))));
function flagsFrom(findings) {
  const m = new Map();
  for (const f of findings || []) for (const id of f.entities || []) {
    const cur = m.get(id);
    if (!cur || SEV_RANK[f.severity] > SEV_RANK[cur]) m.set(id, sevOf(f.severity));
  }
  return m;
}

/* ═══════════════ shell ═══════════════ */
function put(el, ...kids) { el.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false)); }
function empty(title, detail, ...extra) { return h('div', { class: 'empty' }, h('strong', null, title), detail ? h('span', null, detail) : null, ...extra); }
function emptyFor(err) { return err && err.status === 503 ? empty(t('msg.busy')) : empty(t('msg.err'), err && err.message); }

function applyI18n() {
  document.documentElement.lang = S.lang;
  document.documentElement.dir = S.lang === 'ar' ? 'rtl' : 'ltr';
  document.documentElement.dataset.theme = S.theme;
  $$('[data-i18n]').forEach((el) => { el.textContent = t(el.dataset.i18n); });
  $$('[data-i18n-ph]').forEach((el) => { el.placeholder = t(el.dataset.i18nPh); });
  $$('[data-i18n-title]').forEach((el) => { el.title = t(el.dataset.i18nTitle); el.setAttribute('aria-label', t(el.dataset.i18nTitle)); });
}

function buildChrome() {
  $('#brand').replaceChildren(brandMark());
  $('#ev-icon').replaceChildren(icon('chip'));
  $('#btn-register').replaceChildren(icon('plus'));
  for (const id of ['find-search-icon', 'g-search-icon', 'art-search-icon']) $('#' + id).replaceChildren(icon('search'));
  $('#btn-theme').replaceChildren(icon(S.theme === 'dark' ? 'sun' : 'moon'));
  $('#btn-theme').setAttribute('aria-label', t('aria.theme'));
  $('#btn-lang').textContent = S.lang === 'ar' ? 'EN' : 'ع';
  $('#btn-lang').setAttribute('aria-label', t('aria.lang'));
  const nav = $('#rail-nav');
  nav.replaceChildren(...VIEWS.map((v) => h('button', {
    class: 'rail-btn', type: 'button', 'data-view': v, 'aria-current': S.view === v ? 'page' : null, title: t('nav.' + v),
    onclick: () => setView(v),
  }, icon(v), h('span', null, t('nav.' + v)))));
  const run = S.job.status === 'running';
  const b = $('#btn-analyze');
  b.replaceChildren(icon('play'), t('btn.analyze'));
  b.disabled = run || !S.ev;
  $('#btn-register-2').replaceChildren(icon('plus'), t('btn.register'));
  for (const b2 of $$('.dlg .btn-ghost')) b2.formNoValidate = true;
}

function renderTopbar() {
  if (S.meta) {
    $('#case-name').textContent = S.meta.name || '—';
    $('#case-sub').textContent = `schema ${S.meta.schema_version ?? '?'} · ${fmtTime(S.meta.created_at)}`;
  }
  const sel = $('#ev-select');
  sel.replaceChildren(...(S.evs.length
    ? S.evs.map((e) => h('option', { value: e.cache_key }, `${e.kind} · ${base(e.path)}`))
    : [h('option', { value: '' }, t('ev.none'))]));
  if (S.ev) sel.value = S.ev;
  renderJob();
}

function renderJob() {
  const j = S.job, el = $('#job');
  const st = j.status || 'idle';
  el.dataset.state = st;
  const last = j.progress && j.progress.length ? j.progress[j.progress.length - 1] : null;
  $('#job-text').textContent = st === 'running' ? `${t('job.running')}${last ? ' · ' + last.phase : ''}` : t('job.' + (st === 'done' || st === 'error' ? st : 'idle'));
  $('#btn-analyze').disabled = st === 'running' || !S.ev;
}

function setView(v) {
  S.view = v;
  sstore('dfp.view', v);
  $$('.rail-btn[data-view]').forEach((b) => b.setAttribute('aria-current', b.dataset.view === v ? 'page' : 'false'));
  $$('.page').forEach((p) => p.classList.toggle('hidden', p.dataset.page !== v));
  if (v !== 'graph' && gv) gv.stop();
  if (v !== 'overview' && miniGV) miniGV.stop();
  renderView();
}

function renderView() {
  const fn = { overview: renderOverview, case: renderCase, story: renderStory, findings: renderFindings, graph: renderGraph, custody: renderCustody }[S.view];
  return fn();
}

function refreshAll() { buildChrome(); renderTopbar(); renderView(); }

/* ═══════════════ shared bits ═══════════════ */
S._tok = 0; S._atok = 0;
const sevPill = (sev) => h('span', { class: 'pill s-' + sev }, h('span', { class: 'dot s-' + sev }), t('sev.' + sev));
const fmtN = (x) => (Number.isFinite(+x) ? String(Math.round(+x * 100) / 100) : '—');
function kv(obj, skip = []) {
  const dl = h('dl', { class: 'kv' });
  for (const [k, v] of Object.entries(obj)) {
    if (skip.includes(k) || v == null || v === '') continue;
    dl.append(h('dt', null, k), h('dd', null, typeof v === 'object' ? JSON.stringify(v) : String(v)));
  }
  return dl;
}
function goFinding(id) { S.fsel = id; setView('findings'); }
function goGraphFor(entities, finding) { S.pendingFocus = { ids: entities || [], finding }; setView('graph'); }
function attackLink(tech) {
  if (!/^T\d{4}(\.\d{3})?$/.test(tech || '')) return h('span', { class: 'chip' }, tech);
  return h('a', { class: 'chip', href: 'https://attack.mitre.org/techniques/' + tech.replace('.', '/') + '/', target: '_blank', rel: 'noopener noreferrer' }, tech, icon('external'));
}

/* ═══════════════ Overview ═══════════════ */
function renderRunlog() {
  const j = S.job, ol = $('#runlog');
  const rows = [];
  for (const p of j.progress || []) rows.push({ st: String(p.status || '').toLowerCase(), head: p.phase, msg: p.message, ts: p.ts ? new Date(p.ts * 1000).toLocaleTimeString(locale()) : '' });
  for (const [k, v] of Object.entries(j.failures || {})) rows.push({ st: 'error', head: `${k} · ${t('run.failed')}`, msg: v });
  for (const [k, v] of Object.entries(j.skipped || {})) rows.push({ st: 'skip', head: `${k} · ${t('run.skipped')}`, msg: v });
  if (!rows.length) { ol.replaceChildren(h('li', { class: 'muted' }, h('span'), t('ov.nolog'))); return; }
  ol.replaceChildren(...rows.map((r) => h('li', { 'data-st': r.st }, h('span', { class: 'rl-dot' }),
    h('div', null, h('div', null, h('span', { class: 'rl-phase ltr' }, r.head), ' ', h('span', { class: 'rl-ts' }, r.ts)), h('div', { class: 'rl-msg' }, r.msg || '')))));
  if (j.status === 'running') ol.scrollTop = ol.scrollHeight;
}

function renderEvList() {
  const box = $('#evlist');
  if (!S.evs.length) { box.replaceChildren(empty(t('ev.none'), t('ev.none.d'))); return; }
  box.replaceChildren(...S.evs.map((e) => h('div', { class: 'evrow', 'data-active': e.cache_key === S.ev ? 'true' : 'false' },
    h('div', { class: 'evrow-main' },
      h('div', { class: 'evrow-path', title: e.path }, e.path),
      h('div', { class: 'evrow-meta' }, h('span', { class: 'tag' }, e.kind), e.host_id ? h('span', { class: 'ltr' }, e.host_id) : null,
        h('span', null, `${t('ev.size')} ${fmtSize(e.size)}`), h('span', null, `${t('ev.added')} ${fmtTime(e.registered_at)}`),
        h('span', { class: 'ltr mono' }, e.sha256 ? 'sha256 ' + e.sha256.slice(0, 12) + '…' : t('ev.hashing')))),
    e.cache_key === S.ev ? h('span', { class: 'tag' }, t('ev.active'))
      : h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => { S.ev = e.cache_key; sstore('dfp.ev', S.ev); refreshAll(); } }, t('btn.select')))));
}

function ensureMini() {
  if (miniGV) return miniGV;
  const host = $('#mini-graph');
  const cv = h('canvas', { 'aria-hidden': 'true' });
  host.replaceChildren(cv);
  miniGV = new GraphView(cv, { interactive: false, labels: false, shift: 0.16 });
  const go = () => setView('graph');
  host.addEventListener('click', go);
  host.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
  return miniGV;
}

async function renderOverview() {
  const tok = ++S._tok;
  renderRunlog(); renderEvList();
  const mini = ensureMini();
  const ev = S.evs.find((e) => e.cache_key === S.ev);
  const hero = (title, lede, kpis) => {
    $('#ov-title').textContent = title; $('#ov-lede').textContent = lede;
    $('#ov-kpis').replaceChildren(...(kpis || []).map(([v, l]) => h('div', { class: 'kpi' }, h('b', null, nf.format(v)), h('span', null, l))));
  };
  if (!ev) {
    hero(t('ov.t.none'), t('ov.l.none'), []);
    mini.setData([], []); mini.stop();
    $('#sevbar').replaceChildren(); $('#sevlegend').replaceChildren(); $('#toplist').replaceChildren(h('li', { class: 'muted' }, t('ov.nofind')));
    $('#art-bars').replaceChildren(h('li', { class: 'muted' }, t('ov.noart')));
    return;
  }
  const [fR, gR, tR, sR] = await Promise.allSettled([getFindings(ev.cache_key), getGraph(ev.cache_key), getTypes(ev.cache_key), getStatus(ev.cache_key)]);
  if (tok !== S._tok || S.view !== 'overview') return;
  const findings = fR.status === 'fulfilled' ? fR.value : [];
  const graph = gR.status === 'fulfilled' ? gR.value : { nodes: [], edges: [] };
  const types = tR.status === 'fulfilled' ? tR.value : [];
  const busy = [fR, gR, tR].some((r) => r.status === 'rejected' && r.reason && r.reason.status === 503);

  const c = { high: 0, medium: 0, low: 0 };
  findings.forEach((f) => { c[sevOf(f.severity)]++; });
  const procs = graph.nodes.filter((n) => n.kind === 'process').length, eps = graph.nodes.filter((n) => n.kind === 'endpoint').length;
  const analyzed = sR.status === 'fulfilled' ? sR.value.analyzed : false;
  if (busy) hero(t('job.running'), t('msg.busy'), []);
  else if (!analyzed) hero(t('ov.t.ready'), t('ov.l.ready'), []);
  else hero(c.high === 1 ? t('ov.t.high1') : c.high ? t('ov.t.high', { n: c.high }) : t('ov.t.clean'), t('ov.l.found', { p: nf.format(procs), e: nf.format(eps) }),
    [[procs, t('kpi.proc')], [eps, t('kpi.end')], [graph.edges.length, t('kpi.rel')], [findings.length, t('kpi.find')]]);

  const sig = ev.cache_key + ':' + entry(ev.cache_key).rev;
  if (mini._sig !== sig && graph.nodes.length) { mini._sig = sig; mini.setData(graph.nodes, graph.edges, flagsFrom(findings)); }
  else if (!graph.nodes.length) mini.setData([], []);
  mini.start(); mini.resize();

  const bar = $('#sevbar');
  bar.setAttribute('aria-label', ['high', 'medium', 'low'].map((s) => `${t('sev.' + s)} ${c[s]}`).join(', '));
  bar.replaceChildren(...['high', 'medium', 'low'].filter((s) => c[s]).map((s) => { const i = h('i', { class: 's-' + s }); i.style.flex = `${c[s]} 1 0`; return i; }));
  if (!findings.length) bar.replaceChildren(h('i'));
  $('#sevlegend').replaceChildren(...['high', 'medium', 'low'].map((s) => h('li', null, h('span', { class: 'dot s-' + s }), t('sev.' + s), h('b', null, c[s]))));
  $('#toplist').replaceChildren(...(findings.length ? findings.slice(0, 5).map((f) => h('li', { tabindex: 0, onclick: () => goFinding(f.finding_id), onkeydown: (e) => { if (e.key === 'Enter') goFinding(f.finding_id); } },
    h('span', { class: 'dot s-' + sevOf(f.severity) }), h('span', { class: 'tl-title' }, f.title || f.hypothesis_id), h('span', { class: 'tl-score' }, fmtN(f.score)))) : [h('li', { class: 'muted' }, t('ov.nofind'))]));

  const max = Math.max(1, ...types.map((x) => x.n));
  $('#art-bars').replaceChildren(...(types.length ? types.slice(0, 8).map((x) => {
    const fill = h('i'); fill.style.width = Math.max(2, (x.n / max) * 100) + '%';
    return h('li', { tabindex: 0, onclick: () => goArtifacts(x.artifact_type) },
      h('span', { class: 'bar-name ltr' }, x.artifact_type), h('span', { class: 'bar-track' }, fill), h('span', { class: 'bar-n' }, nf.format(x.n)));
  }) : [h('li', { class: 'muted' }, t('ov.noart'))]));
}

/* ═══════════════ Findings ═══════════════ */
async function renderFindings() {
  const tok = ++S._tok;
  if (!S.ev) { $('#flist').replaceChildren(empty(t('ev.none'), t('ev.none.d'))); $('#fdetail').replaceChildren(); $('#sev-seg').replaceChildren(); return; }
  try {
    S.flist = await getFindings(S.ev);
  } catch (e) { if (tok === S._tok) { $('#flist').replaceChildren(emptyFor(e)); $('#fdetail').replaceChildren(); } return; }
  if (tok !== S._tok) return;
  drawFindings();
}

function filteredFindings() {
  const q = S.fq.trim().toLowerCase();
  return (S.flist || []).filter((f) => {
    if (S.sev !== 'all' && f.severity !== S.sev) return false;
    if (!q) return true;
    const hay = [f.title, f.hypothesis_id, ...(f.chain || []).flatMap((c) => [c.label, c.summary, c.signal_id])].join(' ').toLowerCase();
    return hay.includes(q);
  });
}

function drawFindings() {
  const all = S.flist || [];
  const counts = { all: all.length, high: 0, medium: 0, low: 0 };
  all.forEach((f) => { counts[sevOf(f.severity)]++; });
  $('#sev-seg').replaceChildren(...['all', 'high', 'medium', 'low'].map((k) => h('button', { type: 'button', 'aria-pressed': S.sev === k ? 'true' : 'false', onclick: () => { S.sev = k; drawFindings(); } },
    t('sev.' + k), h('span', { class: 'cnt' }, counts[k]))));
  const list = filteredFindings();
  if (!list.some((f) => f.finding_id === S.fsel)) S.fsel = list[0] ? list[0].finding_id : null;
  const ul = $('#flist');
  if (!list.length) { ul.replaceChildren(h('li', null, empty(t('fd.none'), t('fd.none.d')))); $('#fdetail').replaceChildren(empty(t('fd.pick'))); return; }
  ul.replaceChildren(...list.map((f) => {
    const sev = sevOf(f.severity), cl = f.verification && f.verification.cluster;
    return h('li', {
      class: 'fitem s-' + sev, role: 'option', tabindex: 0, 'aria-selected': f.finding_id === S.fsel ? 'true' : 'false', 'data-id': f.finding_id,
      onclick: () => { S.fsel = f.finding_id; drawFindings(); },
      onkeydown: (e) => { if (e.key === 'Enter') { S.fsel = f.finding_id; drawFindings(); } },
    }, h('div', { class: 'fitem-title' }, f.title || f.hypothesis_id), h('span', { class: 'fitem-score' }, fmtN(f.score)),
    h('div', { class: 'fitem-meta' }, h('code', { class: 'ltr' }, f.hypothesis_id), cl ? h('span', { class: 'tag' }, '×' + cl.size) : null));
  }));
  const cur = ul.querySelector('[aria-selected="true"]');
  if (cur) cur.scrollIntoView({ block: 'nearest' });
  $('#fdetail').replaceChildren(findingDetail(list.find((f) => f.finding_id === S.fsel)));
  $('#fdetail').scrollTop = 0;
}

function findingDetail(f) {
  const sev = sevOf(f.severity), v = f.verification || {};
  const labels = new Map();
  (f.chain || []).forEach((c) => labels.set(c.entity_id, c.label || c.entity_id));
  const root = h('div');
  root.append(h('div', { class: 'fd-head' },
    h('div', null, h('h1', null, f.title || f.hypothesis_id),
      h('div', { class: 'fd-id' }, sevPill(sev), h('code', { class: 'ltr' }, `${f.hypothesis_id} · v${f.hypothesis_version ?? '?'}`),
        v.relations_satisfied != null ? h('span', null, t('fd.relations', { n: v.relations_satisfied })) : null)),
    h('div', { class: 'fd-score s-' + sev }, h('b', null, fmtN(f.score)), h('span', null, t('fd.score')))));
  root.append(h('div', { class: 'fd-actions' },
    h('button', { class: 'btn btn-primary', type: 'button', onclick: () => goGraphFor(f.entities, f) }, icon('graph'), t('btn.graph')),
    h('button', { class: 'btn btn-ghost', type: 'button', onclick: openReport }, icon('external'), t('btn.report'))));
  if (v.cluster) root.append(h('p', { class: 'note' }, t('fd.cluster', { n: v.cluster.size })));

  // score breakdown
  const groups = Object.entries(v.groups || {});
  if (groups.length || v.prior != null) {
    const gSum = groups.reduce((s, [, g]) => s + (+g.weight || 0), 0), syn = +v.synergy_total || 0, prior = +v.prior || 0;
    const parts = [...groups.map(([name, g]) => ({ cls: 'bd-group', w: +g.weight || 0, label: fmtN(g.weight), name: `${g.role || name}` })), ...(syn ? [{ cls: 'bd-syn', w: syn, label: fmtN(syn), name: t('fd.synergy') }] : [])];
    const bar = h('div', { class: 'breakdown', role: 'img', 'aria-label': t('fd.breakdown') });
    for (const p of parts) { const d = h('div', { class: p.cls }, p.w > 0.6 ? p.label : ''); d.style.flex = `${Math.max(p.w, 0.15)} 1 0`; d.title = `${p.name}: ${p.label}`; bar.append(d); }
    root.append(h('section', { class: 'fd-sec' }, h('h2', null, t('fd.breakdown')), bar,
      h('div', { class: 'bd-legend ltr' }, h('span', null, h('i', { class: 'sw bd-prior' }), `${t('fd.prior')} ${fmtN(prior)}`),
        ...parts.map((p) => h('span', null, h('i', { class: 'sw ' + p.cls }), `${p.name} ${p.label}`))),
      h('p', { class: 'note ltr' }, `${t('fd.formula', { p: fmtN(prior), g: fmtN(gSum), s: fmtN(syn) })} = ${fmtN(f.score)}`)));
  }

  // evidence chain
  if ((f.chain || []).length) {
    root.append(h('section', { class: 'fd-sec' }, h('h2', null, t('fd.chain'), h('span', { class: 'tag' }, f.chain.length)),
      h('ol', { class: 'chain' }, f.chain.map((c) => h('li', { class: 'step' + (c.counted === false ? ' not-counted' : '') },
        h('span', { class: 'step-dot' }),
        h('div', null,
          h('div', { class: 'step-role' }, h('span', null, c.role), h('code', { class: 'ltr' }, c.signal_id), c.counted === false ? h('span', null, t('fd.notcounted')) : null),
          h('div', { class: 'step-sum' }, c.summary || ''), h('div', { class: 'step-ent ltr' }, c.label || c.entity_id)),
        h('span', { class: 'step-w' }, (c.weight > 0 ? '+' : '') + fmtN(c.weight)))))));
  }

  if ((f.entities || []).length) {
    root.append(h('section', { class: 'fd-sec' }, h('h2', null, t('fd.entities')),
      h('div', { class: 'chips' }, f.entities.map((id) => h('button', { class: 'chip is-entity ltr', type: 'button', title: id, onclick: () => goGraphFor([id], f) }, labels.get(id) || id)))));
  }

  const cols = h('div', { class: 'cols2' });
  if ((f.missing || []).length) cols.append(h('section', { class: 'fd-sec' }, h('h2', null, t('fd.missing')), h('ul', { class: 'klist miss' }, f.missing.map((m) => h('li', null, m)))));
  if ((f.benign || []).length) cols.append(h('section', { class: 'fd-sec' }, h('h2', null, t('fd.benign')), h('ul', { class: 'klist benign' }, f.benign.map((m) => h('li', null, m)))));
  if (cols.children.length) root.append(cols);

  if ((f.attack || []).length) root.append(h('section', { class: 'fd-sec' }, h('h2', null, t('fd.attack')), h('div', { class: 'chips ltr' }, f.attack.map((a) => attackLink(a.technique)))));
  if ((f.baseline_matches || []).length) root.append(h('section', { class: 'fd-sec' }, h('h2', null, t('fd.baseline')), h('div', { class: 'chips ltr' }, f.baseline_matches.map((m) => h('span', { class: 'chip' }, m)))));

  if (v.cluster && (v.cluster.members || []).length > 1) {
    root.append(h('section', { class: 'fd-sec' }, h('h2', null, t('fd.cluster', { n: v.cluster.size })),
      h('table', { class: 'mini-table' }, h('tbody', null, v.cluster.members.map((m) => h('tr', null,
        h('td', { class: 'ltr' }, (m.labels || []).join(', ') || (m.entities || []).join(', ')), h('td', { class: 'ltr mono' }, fmtN(m.score)),
        h('td', null, h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => goGraphFor(m.entities, f) }, t('btn.graph')))))))));
  }
  root.append(h('p', { class: 'note fd-sec' }, t('fd.note')));
  return root;
}

async function openReport() {
  if (!S.ev) return;
  try {
    const r = await fetch(`/api/evidence/${S.ev}/report?lang=${S.lang}`, { headers: { 'X-DFP-Token': token } });
    if (!r.ok) throw new ApiError(r.status, (await r.json().catch(() => ({}))).detail || r.statusText);
    window.open(URL.createObjectURL(await r.blob()), '_blank', 'noopener');
  } catch (e) { toast(e.message || t('msg.err'), true); }
}

/* ═══════════════ Graph ═══════════════ */
function showGraphEmpty(title, detail) {
  const el = $('#gempty');
  el.replaceChildren(h('div', null, h('strong', null, title), detail || ''));
  el.classList.remove('hidden');
  $('#gstats').replaceChildren(); hideDrawer();
}
function hideDrawer() { $('#gdrawer').classList.add('hidden'); }

function buildGraphChrome() {
  if (!gv) return;
  const modes = [['3d', 'cube', 'gr.3d'], ['2d', 'plane', 'gr.2d'], ['tree', 'tree', 'gr.tree']];
  $('#gmode').replaceChildren(...modes.map(([m, ic, k]) => h('button', {
    type: 'button', 'aria-pressed': S.gmode === m ? 'true' : 'false',
    onclick: () => { S.gmode = m; gv.setMode(m); buildGraphChrome(); },
  }, icon(ic), t(k))));
  const tool = (ic, key, pressed, fn) => h('button', { type: 'button', title: t(key), 'aria-label': t(key), 'aria-pressed': pressed == null ? null : String(pressed), onclick: fn }, icon(ic));
  $('#gtools').replaceChildren(
    tool('rotate', 'gr.rotate', gv.autoRotate, () => { gv.setAutoRotate(!gv.autoRotate); buildGraphChrome(); }),
    tool('fit', 'gr.fit', null, () => gv.fit(true)),
    tool('target', 'gr.threats', S.gThreats, () => { S.gThreats = !S.gThreats; gv.setThreatFocus(S.gThreats); buildGraphChrome(); updateGraphStats(); }),
  );
  const kindRow = (kind, cls, key) => h('div', { class: 'lg-row' }, h('button', { type: 'button', 'aria-pressed': S.gHidden.has(kind) ? 'false' : 'true',
    onclick: () => { S.gHidden.has(kind) ? S.gHidden.delete(kind) : S.gHidden.add(kind); gv.setKindHidden(kind, S.gHidden.has(kind)); buildGraphChrome(); updateGraphStats(); } },
    h('span', { class: 'lg-ln ' + cls }), t(key)));
  $('#glegend').replaceChildren(
    h('div', { class: 'lg-row' }, h('span', { class: 'lg-sw proc' }), t('gr.proc')),
    h('div', { class: 'lg-row' }, h('span', { class: 'lg-sw end' }), t('gr.end')),
    h('div', { class: 'lg-row' }, h('span', { class: 'lg-sw flag' }), t('gr.flag')),
    h('div', { class: 'lg-sep' }),
    kindRow('parent_of', 'parent', 'gr.parent'), kindRow('connected_to', 'conn', 'gr.conn'), kindRow('handle_to', 'handle dash', 'gr.handle'));
  updateGraphStats();
}

function updateGraphStats() {
  if (!gv) return;
  const s = gv.stats();
  $('#gstats').replaceChildren(
    h('div', { class: 'ltr' }, `${t('gr.nodes', { n: nf.format(s.nodes) })} · ${t('gr.edges', { e: nf.format(s.edges) })}` + (s.nodes < s.total ? ` / ${nf.format(s.total)}` : '')),
    h('div', { class: 'hint', dir: 'auto' }, t(S.gmode === '3d' ? 'gr.hint' : 'gr.hint2')));
}

function ensureGraph() {
  if (gv) return;
  gv = new GraphView($('#gcanvas'));
  gv.onSelect = (n) => { if (n) showNodeDrawer(n); else { gv.clearFocus(); hideDrawer(); } };
  gv.onChange = () => { updateGraphStats(); };
  gv.onHover = (n, x, y) => {
    const tip = $('#gtip');
    if (!n) { tip.classList.add('hidden'); return; }
    tip.replaceChildren(h('b', { class: 'ltr' }, n.label), h('span', null, [n.kind, n.props && n.props.pid != null ? 'pid ' + n.props.pid : null].filter(Boolean).join(' · ')));
    tip.classList.remove('hidden');
    const W = $('#gstage').clientWidth;
    tip.style.left = Math.min(x + 16, W - tip.offsetWidth - 10) + 'px'; tip.style.top = Math.max(8, y + 16) + 'px';
  };
  let timer = 0;
  $('#g-search').addEventListener('input', (e) => {
    clearTimeout(timer);
    timer = setTimeout(() => { gv.setQuery(e.target.value); }, 120);
  });
  $('#g-search').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { gv.setQuery(e.target.value); const m = gv.firstMatch(); if (m) gv.select(m, { focus: true }); }
    if (e.key === 'Escape') { e.target.value = ''; gv.setQuery(''); }
  });
  buildGraphChrome();
}

async function renderGraph() {
  const tok = ++S._tok;
  ensureGraph();
  $('#gempty').classList.add('hidden');
  if (!S.ev) { showGraphEmpty(t('gr.empty'), t('ev.none.d')); return; }
  let g, f;
  try { [g, f] = await Promise.all([getGraph(S.ev), getFindings(S.ev).catch(() => [])]); }
  catch (e) { if (tok === S._tok) showGraphEmpty(e.status === 503 ? t('job.running') : t('msg.err'), e.status === 503 ? t('msg.busy') : e.message); return; }
  if (tok !== S._tok || S.view !== 'graph') return;
  if (!g.nodes.length) { gv.setData([], []); showGraphEmpty(t('gr.empty'), t('gr.empty.d')); return; }
  const sig = S.ev + ':' + entry(S.ev).rev;
  if (gv._sig !== sig) {
    gv._sig = sig; gv._findings = f;
    gv.mode = S.gmode;
    gv.setData(g.nodes, g.edges, flagsFrom(f));
    for (const k of S.gHidden) gv.setKindHidden(k, true);
    if (S.gThreats) gv.setThreatFocus(true);
  }
  gv.start(); gv.resize();
  buildGraphChrome();
  const pf = S.pendingFocus;
  if (pf) {
    S.pendingFocus = null;
    requestAnimationFrame(() => {
      if (pf.ids.length === 1 && gv.byId.get(pf.ids[0])) { gv.select(pf.ids[0], { focus: true }); }
      else if (gv.focusEntities(pf.ids)) showFocusDrawer(pf.finding, pf.ids);
    });
  }
}

function drawerShell(title, ...body) {
  const d = $('#gdrawer');
  put(d, h('div', { class: 'dr-head' }, h('h3', { class: 'ltr' }, title),
    h('button', { class: 'dr-close', type: 'button', 'aria-label': 'Close', onclick: () => { gv.select(null); gv.clearFocus(); hideDrawer(); } }, icon('close'))), body);
  d.classList.remove('hidden');
  d.scrollTop = 0;
}

function showFocusDrawer(f, ids) {
  const sev = sevOf(f && f.severity);
  const labels = new Map(((f && f.chain) || []).map((c) => [c.entity_id, c.label]));
  drawerShell(f ? (f.title || f.hypothesis_id) : t('gr.focus'),
    h('div', { class: 'chips' }, sevPill(sev)),
    h('h3', { class: 'sub-h' }, t('gr.focus')),
    h('div', { class: 'chips' }, ids.map((id) => h('button', { class: 'chip is-entity ltr', type: 'button', onclick: () => gv.select(id, { focus: true }) }, labels.get(id) || (gv.byId.get(id) || {}).label || id))),
    h('div', { class: 'drawer-actions' }, f && f.finding_id ? h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => goFinding(f.finding_id) }, t('btn.finding')) : null));
}

function showNodeDrawer(n) {
  const sevs = (gv._findings || []).filter((f) => (f.entities || []).includes(n.id));
  const relText = (nb) => (nb.kind === 'parent_of' ? t(nb.dir === 'in' ? 'rel.parent' : 'rel.child') : nb.kind === 'connected_to' ? t('rel.conn') : t(nb.dir === 'out' ? 'rel.handle' : 'rel.handled'));
  const nbs = gv.neighbors(n).sort((a, b) => a.kind.localeCompare(b.kind) || a.node.label.localeCompare(b.node.label));
  const p = n.props || {};
  const info = {}; info[t('gr.kind')] = n.kind; if (p.pid != null) info[t('gr.pid')] = p.pid; if (p.image_path) info[t('gr.path')] = p.image_path; info[t('gr.id')] = n.id;
  for (const [k, v] of Object.entries(p)) if (!['pid', 'image_path'].includes(k) && v != null) info[k] = v;
  drawerShell(n.label,
    n.sev ? h('div', { class: 'chips' }, sevPill(n.sev)) : null,
    h('div', { class: 'sub-h' }), kv(info),
    sevs.length ? [h('h3', { class: 'sub-h' }, t('gr.findings')), h('ul', { class: 'nb-list' }, sevs.map((f) => h('li', { onclick: () => goFinding(f.finding_id) }, h('span', { class: 'dot s-' + sevOf(f.severity) }), f.title || f.hypothesis_id, h('span', { class: 'nb-k' }, fmtN(f.score)))))] : null,
    nbs.length ? [h('h3', { class: 'sub-h' }, `${t('gr.links')} · ${nbs.length}`), h('ul', { class: 'nb-list' }, nbs.slice(0, 60).map((nb) => h('li', { onclick: () => gv.select(nb.node, { focus: true }) }, h('span', { class: 'ltr' }, nb.node.label), h('span', { class: 'nb-k' }, relText(nb)))))] : null,
    n.kind === 'process' ? h('div', { class: 'drawer-actions' }, h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => goArtifacts('process') }, t('btn.artifacts'))) : null);
}

/* ═══════════════ My case: two audiences, one page ═══════════════ */
function goArtifacts(kind, q) {
  if (kind && kind !== S.art.kind) resetArt(kind);
  S.art.offset = 0; S.art.q = q || ''; S.art.sortKey = null; S.art.filters = [];
  S.caseTab = 'expert';
  setView('case');
}

function renderCase() {
  const tab = S.caseTab === 'expert' ? 'expert' : 'simple';
  $('#case-tabs').replaceChildren(...['simple', 'expert'].map((k) => h('button', {
    type: 'button', role: 'tab', 'aria-pressed': tab === k ? 'true' : 'false',
    onclick: () => { S.caseTab = k; store('dfp.tab', k); renderCase(); },
  }, t('case.' + k))));
  $('#case-hint').textContent = t('case.hint.' + tab);
  $('#case-simple').classList.toggle('hidden', tab !== 'simple');
  $('#case-expert').classList.toggle('hidden', tab !== 'expert');
  $('#art-search').value = S.art.q || '';
  $('#art-cols').replaceChildren(t('ex.columns') + ' ▾');
  $('#art-labels').replaceChildren(t(S.art.friendly ? 'ex.labels.friendly' : 'ex.labels.raw'));
  $('#art-labels').setAttribute('aria-pressed', String(!!S.art.friendly));
  $('#art-export').replaceChildren(icon('copy'), t('ex.export'));
  return tab === 'simple' ? renderSimple() : renderArtifacts();
}

/* ───────── plain summary ───────── */
async function renderSimple() {
  const tok = ++S._tok, box = $('#case-simple');
  if (!S.ev) { box.replaceChildren(h('div', { class: 'simple' }, empty(t('ev.none'), t('ev.none.d')))); return; }
  let findings, graph;
  try { [findings, graph] = await Promise.all([getFindings(S.ev), getGraph(S.ev).catch(() => ({ nodes: [], edges: [] }))]); }
  catch (e) { if (tok === S._tok) box.replaceChildren(h('div', { class: 'simple' }, emptyFor(e))); return; }
  if (tok !== S._tok) return;
  const status = await getStatus(S.ev).catch(() => ({ analyzed: false, failures: {}, skipped: {} }));
  const incidents = await getIncidents(S.ev).catch(() => []);
  if (tok !== S._tok) return;
  if (!status.analyzed) {
    box.replaceChildren(h('div', { class: 'simple' }, h('div', { class: 'sm-empty' }, h('h1', null, t('sm.run.t')), h('p', { class: 'lede' }, t('sm.run.d')),
      h('button', { class: 'btn btn-primary', type: 'button', onclick: () => $('#btn-analyze').click() }, icon('play'), t('sm.run.b')))));
    return;
  }
  const c = { high: 0, medium: 0, low: 0 };
  findings.forEach((f) => { c[sevOf(f.severity)]++; });
  incidents.forEach((i) => { c[sevOf(i.severity)] = Math.max(c[sevOf(i.severity)], 1); });  // a low-and-slow story can outrank every single finding
  const level = c.high ? 'high' : c.medium ? 'medium' : c.low ? 'low' : 'none';
  const procs = graph.nodes.filter((n) => n.kind === 'process').length, eps = graph.nodes.filter((n) => n.kind === 'endpoint').length;

  // merge many technical alerts into a few plain-language situations
  const groups = new Map();
  for (const f of findings) {
    const cat = catOf(f.hypothesis_id), sev = sevOf(f.severity), key = cat;
    const g = groups.get(key) || { cat, sev, items: [], who: new Set(), why: [], benign: new Set() };
    if (SEV_RANK[sev] > SEV_RANK[g.sev]) g.sev = sev;
    g.items.push(f);
    (f.chain || []).forEach((x) => { if (x.label) g.who.add(x.label); });
    (f.chain || []).filter((x) => x.counted !== false && x.summary).forEach((x) => { if (!g.why.includes(x.summary)) g.why.push(x.summary); });
    (f.benign || []).forEach((b) => g.benign.add(b));
    groups.set(key, g);
  }
  const list = [...groups.values()].sort((a, b) => SEV_RANK[b.sev] - SEV_RANK[a.sev] || Math.max(...b.items.map((f) => f.score)) - Math.max(...a.items.map((f) => f.score)));
  const txt = CAT_TEXT[S.lang] || CAT_TEXT.en;

  const root = h('div', { class: 'simple' });
  root.append(h('section', { class: 'verdict lv-' + level },
    h('h1', null, t('sm.v.' + level)), h('p', null, t('sm.v.' + level + '.d')),
    h('div', { class: 'verdict-meta' }, level !== 'none' ? h('span', null, t('sm.counts', { s: c.high, m: c.medium, l: c.low })) : null,
      h('span', null, t('sm.scope', { p: nf.format(procs), e: nf.format(eps) }))),
    Object.keys(status.failures || {}).length || status.budget_exhausted ? h('p', { class: 'incomplete' }, t('sm.incomplete', { n: Object.keys(status.failures || {}).length })) : null,
    h('p', { class: 'caveat' }, t('sm.caveat'))));

  if (incidents.length) {
    root.append(h('h2', { class: 'sm-h' }, t('sm.story')), h('p', { class: 'muted' }, t('sm.story.d')));
    for (const inc of incidents.slice(0, 3)) {
      root.append(h('article', { class: 'sm-card lv-' + sevOf(inc.severity) },
        h('div', { class: 'sm-card-head' }, h('span', { class: 'sm-badge lv-' + sevOf(inc.severity) }, t('sm.lvl.' + sevOf(inc.severity))), h('span', { class: 'sm-conf' }, t('sm.conf.' + sevOf(inc.severity)))),
        h('h3', null, incidentTitle(inc, findings)), stageStrip(inc.stages, false),
        h('div', { class: 'sm-actions' }, h('button', { class: 'btn btn-primary btn-sm', type: 'button', onclick: () => goStory(inc.incident_id) }, icon('story'), t('sm.story.open')))));
    }
  }
  if (list.length) {
    root.append(h('h2', { class: 'sm-h' }, t('sm.found')));
    for (const g of list) {
      const [title, means, todo] = txt[g.cat] || txt.other;
      const top = g.items[0];
      const why = g.why.slice(0, 4), benign = [...g.benign].slice(0, 3), who = [...g.who].slice(0, 8);
      root.append(h('article', { class: 'sm-card lv-' + g.sev },
        h('div', { class: 'sm-card-head' }, h('span', { class: 'sm-badge lv-' + g.sev }, t('sm.lvl.' + g.sev)), h('span', { class: 'sm-conf' }, t('sm.conf.' + g.sev)),
          g.items.length > 1 ? h('span', { class: 'sm-conf' }, t('sm.times', { n: g.items.length })) : null),
        h('h3', null, title),
        h('div', { class: 'sm-row' }, h('h4', null, t('sm.means')), h('p', null, means)),
        h('div', { class: 'sm-row sm-todo' }, h('h4', null, t('sm.todo')), h('p', null, todo)),
        who.length ? h('div', { class: 'sm-row' }, h('h4', null, t('sm.who')), h('div', { class: 'chips ltr' }, who.map((w) => h('span', { class: 'chip' }, w)))) : null,
        (why.length || benign.length) ? h('details', { class: 'sm-more' }, h('summary', null, t('sm.why')),
          why.length ? h('ul', { class: 'klist' }, why.map((w) => h('li', null, w))) : null,
          benign.length ? [h('h4', null, t('sm.harmless')), h('ul', { class: 'klist benign' }, benign.map((b) => h('li', null, b)))] : null) : null,
        h('div', { class: 'sm-actions' },
          h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => goGraphFor([...new Set(g.items.flatMap((f) => f.entities || []))], top) }, icon('graph'), t('btn.graph')),
          h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => goFinding(top.finding_id) }, t('sm.tech')))));
    }
  }

  const steps = [1, 2, 3].map((i) => `sm.now.${level}.${i}`).filter((k) => I18N[S.lang][k] || I18N.en[k]);
  root.append(h('section', { class: 'sm-now' }, h('h2', { class: 'sm-h' }, t('sm.now')), h('ol', { class: 'sm-steps' }, steps.map((k) => h('li', null, t(k))))));
  root.append(h('section', null, h('h2', { class: 'sm-h' }, t('sm.gloss')),
    ...['process', 'memory', 'malware', 'c2', 'inject', 'persist'].map((k) => { const [term, def] = t('g.' + k); return h('details', { class: 'sm-gloss' }, h('summary', null, term), h('p', null, def)); })));
  box.replaceChildren(root);
  box.scrollTop = 0;
}

/* ───────── investigator workbench: raw tables, paged by the server ───────── */
const PID_KEYS = new Set(['pid', 'ppid', 'owner_pid', 'target_pid', 'tid']);
const DEFAULT_HIDDEN = ['entity_id', 'owner_entity_id', 'extractor_id'];
const EXPORT_CAP = 5000;
/* friendly column names: [label en, label ar, help en, help ar] */
const COLS = {
  pid: ['Process ID', 'معرّف العملية', 'The number Windows gives a running program.', 'الرقم الذي يعطيه ويندوز للبرنامج العامل.'],
  ppid: ['Parent process ID', 'معرّف العملية الأب', 'The program that started this one.', 'البرنامج الذي شغّل هذا البرنامج.'],
  owner_pid: ['Process ID', 'معرّف العملية', 'The program this row belongs to.', 'البرنامج الذي يخصه هذا الصف.'],
  target_pid: ['Target process ID', 'معرّف العملية الهدف', 'The program this handle points to.', 'البرنامج الذي يشير إليه المقبض.'],
  tid: ['Thread ID', 'معرّف الخيط', 'A thread is one line of work inside a program.', 'الخيط خط عمل واحد داخل برنامج.'],
  name: ['Name', 'الاسم', 'Program file name.', 'اسم ملف البرنامج.'],
  process_name: ['Process name', 'اسم العملية', 'Program file name.', 'اسم ملف البرنامج.'],
  image_path: ['File path', 'مسار الملف', 'Where the program file lives on disk.', 'مكان ملف البرنامج على القرص.'],
  cmdline: ['Command line', 'سطر الأوامر', 'Exactly how the program was started, with its options.', 'كيف شُغّل البرنامج بالضبط مع خياراته.'],
  create_time: ['Started at (UTC)', 'وقت البدء (UTC)', 'When the program started.', 'وقت بدء البرنامج.'],
  eprocess_addr: ['Kernel address', 'عنوان في النواة', 'Where Windows keeps this process record in memory.', 'مكان سجل العملية في ذاكرة ويندوز.'],
  source_ref: ['Source in image', 'المصدر في الصورة', 'Where in the memory image this row was read from.', 'موضع قراءة هذا الصف داخل صورة الذاكرة.'],
  extractor_id: ['Extractor', 'المستخرِج', 'The tool that produced this row.', 'الأداة التي أنتجت هذا الصف.'],
  entity_id: ['Entity ID', 'معرّف الكيان', 'Internal ID used to link rows together.', 'معرّف داخلي لربط الصفوف.'],
  owner_entity_id: ['Owner entity', 'كيان المالك', 'Internal ID of the owning process.', 'المعرّف الداخلي للعملية المالكة.'],
  protocol: ['Protocol', 'البروتوكول', 'Network protocol (TCP or UDP).', 'بروتوكول الشبكة (TCP أو UDP).'],
  local_addr: ['Local address', 'العنوان المحلي', 'This computer’s address.', 'عنوان هذا الجهاز.'],
  local_port: ['Local port', 'المنفذ المحلي', 'Port on this computer.', 'المنفذ على هذا الجهاز.'],
  remote_addr: ['Remote address', 'العنوان البعيد', 'The other side of the connection.', 'الطرف الآخر من الاتصال.'],
  remote_port: ['Remote port', 'المنفذ البعيد', 'Port on the other side.', 'المنفذ على الطرف الآخر.'],
  state: ['State', 'الحالة', 'Connection state, e.g. ESTABLISHED = in use.', 'حالة الاتصال، مثل ESTABLISHED = قيد الاستخدام.'],
  handle_type: ['Handle type', 'نوع المقبض', 'What kind of object is held open.', 'نوع الكائن المفتوح.'],
  target_name: ['Target', 'الهدف', 'Name of the file, key or object held open.', 'اسم الملف أو المفتاح أو الكائن المفتوح.'],
  granted_access: ['Access rights', 'صلاحيات الوصول', 'Permission bits granted. High values mean wide access.', 'بتّات الصلاحية الممنوحة. القيم العالية تعني وصولًا واسعًا.'],
  start_addr: ['Start address', 'عنوان البداية', 'Where this memory region begins.', 'بداية منطقة الذاكرة.'],
  end_addr: ['End address', 'عنوان النهاية', 'Where this memory region ends.', 'نهاية منطقة الذاكرة.'],
  protection: ['Protection', 'الحماية', 'Allowed actions. EXECUTE+WRITE together is a red flag.', 'الإجراءات المسموحة. جمع التنفيذ والكتابة علامة مريبة.'],
  is_private: ['Private', 'خاصة', 'Memory owned only by this process (not a loaded file).', 'ذاكرة تخص هذه العملية وحدها (ليست ملفًا محمّلًا).'],
  mapped_file: ['Mapped file', 'الملف المربوط', 'The file backing this region, if any.', 'الملف الذي تستند إليه المنطقة إن وجد.'],
  rule: ['Rule', 'القاعدة', 'Which pattern rule matched.', 'أي قاعدة نمط طابقت.'],
  offset: ['Offset', 'الإزاحة', 'Position of the match.', 'موضع المطابقة.'],
  start_vpn: ['Start page', 'صفحة البداية', 'First memory page of the region.', 'أول صفحة ذاكرة في المنطقة.'],
  end_vpn: ['End page', 'صفحة النهاية', 'Last memory page of the region.', 'آخر صفحة ذاكرة في المنطقة.'],
  tag: ['Tag', 'الوسم', 'Kernel tag of the memory block.', 'وسم النواة لكتلة الذاكرة.'],
  commit_charge: ['Committed pages', 'صفحات محجوزة', 'How much memory is really in use.', 'مقدار الذاكرة المستخدمة فعلًا.'],
  private_memory: ['Private', 'خاصة', 'Not backed by a file on disk.', 'غير مدعومة بملف على القرص.'],
  note: ['Note', 'ملاحظة', 'What the tool noticed.', 'ما لاحظته الأداة.'],
  start_address: ['Start address', 'عنوان البداية', 'Where the thread begins running.', 'مكان بدء تشغيل الخيط.'],
  start_path: ['Starts in', 'يبدأ في', 'The module the thread starts in.', 'الوحدة التي يبدأ فيها الخيط.'],
  key_path: ['Registry key', 'مفتاح السجل', 'Location in the Windows registry.', 'الموقع في سجل ويندوز.'],
  value_name: ['Value name', 'اسم القيمة', 'Name of the setting.', 'اسم الإعداد.'],
  value_data: ['Value', 'القيمة', 'Content of the setting.', 'محتوى الإعداد.'],
  task_name: ['Task name', 'اسم المهمة', 'Scheduled task name.', 'اسم المهمة المجدولة.'],
  task_path: ['Task path', 'مسار المهمة', 'Where the task is stored.', 'مكان تخزين المهمة.'],
  command: ['Command', 'الأمر', 'What the task runs.', 'ما تشغّله المهمة.'],
  author: ['Author', 'المؤلف', 'Who created it.', 'من أنشأها.'],
  enabled: ['Enabled', 'مفعّلة', 'Whether it is active.', 'هل هي فعّالة.'],
  driver_name: ['Driver', 'المشغّل', 'Kernel driver name.', 'اسم مشغّل النواة.'],
  driver_path: ['Driver file', 'ملف المشغّل', 'Where the driver file lives.', 'مكان ملف المشغّل.'],
  service_name: ['Service', 'الخدمة', 'Windows service name.', 'اسم خدمة ويندوز.'],
  module_name: ['Module', 'الوحدة', 'Module (library or driver) name.', 'اسم الوحدة (مكتبة أو مشغّل).'],
  function_name: ['Function', 'الدالة', 'System function name.', 'اسم دالة النظام.'],
  is_hooked: ['Hooked', 'معلَّق (hook)', 'Redirected somewhere else, a rootkit sign.', 'محوَّل إلى مكان آخر، علامة على جذر خفي.'],
  app_name: ['Program', 'البرنامج', 'Program the user ran.', 'البرنامج الذي شغّله المستخدم.'],
  run_count: ['Times run', 'مرات التشغيل', 'How many times it was started.', 'عدد مرات التشغيل.'],
  last_run_time: ['Last run (UTC)', 'آخر تشغيل (UTC)', 'Most recent start.', 'آخر بدء.'],
  path: ['Path', 'المسار', 'File path.', 'مسار الملف.'],
  last_modified: ['Last modified (UTC)', 'آخر تعديل (UTC)', 'When the file last changed.', 'آخر تغيير للملف.'],
  executed: ['Executed', 'نُفّذ', 'Whether it is known to have run.', 'هل يُعرف أنه شُغّل.'],
  var_name: ['Variable', 'المتغير', 'Environment variable name.', 'اسم متغير البيئة.'],
  var_value: ['Value', 'القيمة', 'Environment variable content.', 'محتوى متغير البيئة.'],
  privilege_name: ['Privilege', 'الامتياز', 'A special right held by the process.', 'صلاحية خاصة تحملها العملية.'],
  display_name: ['Display name', 'الاسم المعروض', 'Friendly name shown in the services list.', 'الاسم الظاهر في قائمة الخدمات.'],
  binary_path: ['Program run', 'البرنامج المشغَّل', 'Executable and options the service starts.', 'الملف التنفيذي وخياراته الذي تشغّله الخدمة.'],
  service_dll: ['Service DLL', 'مكتبة الخدمة', 'Library an svchost-hosted service loads.', 'المكتبة التي تحمّلها خدمة مستضافة في svchost.'],
  start_type: ['Starts', 'نوع البدء', 'When Windows starts it (auto, manual, disabled).', 'متى يبدؤها ويندوز (تلقائي أو يدوي أو معطّل).'],
  service_type: ['Service type', 'نوع الخدمة', 'Own process or shared host.', 'عملية مستقلة أو مضيف مشترك.'],
  module_name: ['Library', 'المكتبة', 'File name of the DLL.', 'اسم ملف المكتبة.'],
  base_addr: ['Load address', 'عنوان التحميل', 'Where it was loaded in memory.', 'موضع تحميلها في الذاكرة.'],
  load_time: ['Loaded at (UTC)', 'وقت التحميل (UTC)', 'When it was loaded.', 'وقت تحميلها.'],
  is_enabled: ['Enabled', 'مفعّل', 'Whether the right is switched on.', 'هل الصلاحية مفعّلة.'],
};
const colLabel = (c) => { const x = COLS[c]; return S.art.friendly && x ? x[S.lang === 'ar' ? 1 : 0] : c; };
const colHelp = (c) => { const x = COLS[c]; return x ? `${c} — ${x[S.lang === 'ar' ? 3 : 2]}` : c; };
const OP_KEYS = { contains: 'ex.contains', eq: 'ex.eq', ne: 'ex.ne', gt: 'ex.gt', lt: 'ex.lt', empty: 'ex.empty', notempty: 'ex.notempty' };
const getStatus = (k) => cached(k, 'status', () => api(`/evidence/${k}/analysis`));
const getTables = (k) => cached(k, 'tables', () => api(`/evidence/${k}/tables`));

function artInfo() { return (S.art.tables || []).find((x) => x.artifact_type === S.art.kind) || null; }
function colMeta(name) { const i = artInfo(); return i ? i.columns.find((c) => c.name === name) : null; }
function visibleCols() { const i = artInfo(); return i ? i.columns.filter((c) => !c.internal && !S.art.hidden.has(c.name)).map((c) => c.name) : []; }
function rowsQuery(extra = {}) {
  const a = S.art, p = new URLSearchParams({ limit: String(a.limit), offset: String(a.offset) });
  if (a.q.trim()) p.set('q', a.q.trim());
  if (a.sortKey) { p.set('sort', a.sortKey); p.set('dir', a.sortDir > 0 ? 'asc' : 'desc'); }
  if (a.filters.length) p.set('filters', JSON.stringify(a.filters));
  for (const [k, v] of Object.entries(extra)) p.set(k, v);
  return p;
}

function resetArt(kind) {
  const a = S.art;
  a.kind = kind; a.offset = 0; a.q = ''; a.sortKey = null; a.sortDir = 1; a.filters = []; a.hidden = new Set(DEFAULT_HIDDEN);
  const box = $('#art-search'); if (box) box.value = '';
}

async function renderArtifacts() {
  const tok = ++S._tok, wrap = $('#art-wrap');
  closePop(); $('#art-drawer').classList.add('hidden');
  if (!S.ev) { $('#typelist').replaceChildren(empty(t('ev.none'))); wrap.replaceChildren(empty(t('ev.none.d'))); $('#art-pager').replaceChildren(); $('#art-title').textContent = ''; $('#art-about').replaceChildren(); return; }
  try { S.art.tables = await getTables(S.ev); } catch (e) { if (tok === S._tok) { $('#typelist').replaceChildren(emptyFor(e)); wrap.replaceChildren(emptyFor(e)); } return; }
  if (tok !== S._tok) return;
  const tables = S.art.tables;
  if (!tables.some((x) => x.artifact_type === S.art.kind)) resetArt(tables[0] ? tables[0].artifact_type : null);
  if (!S.art.hidden) S.art.hidden = new Set(DEFAULT_HIDDEN);
  const pick = (k) => { resetArt(k); renderArtifacts(); };
  $('#typelist').replaceChildren(...(tables.length ? tables.map((x) => h('li', {
    role: 'option', tabindex: 0, 'aria-selected': x.artifact_type === S.art.kind ? 'true' : 'false', title: x.files.map((f) => `${f.extractor_id} v${f.extractor_version}`).join(', '),
    onclick: () => pick(x.artifact_type), onkeydown: (e) => { if (e.key === 'Enter') pick(x.artifact_type); },
  }, h('span', { class: 'tn ltr' }, x.artifact_type), h('span', { class: 'tc' }, nf.format(x.rows)))) : [empty(t('ov.noart'))]));
  const info = artInfo();
  $('#art-title').textContent = S.art.kind || '';
  const hint = ((ART_HINT[S.lang] || ART_HINT.en)[S.art.kind]) || null;
  put($('#art-about'), hint ? [h('p', null, h('b', null, t('ex.what') + ': '), hint[0]), h('p', null, h('b', null, t('ex.look') + ': '), hint[1])] : null,
    info ? h('p', { class: 'src ltr' }, t('ex.from') + ' ' + info.files.map((f) => `${f.extractor_id}@${f.extractor_version}`).join(' · ')) : null);
  $('#art-search').value = S.art.q || '';
  if (!S.art.kind) { wrap.replaceChildren(empty(t('art.pick'))); $('#art-pager').replaceChildren(); return; }
  drawFilterChips();
  await loadArtifactPage();
}

async function loadArtifactPage() {
  const a = S.art, wrap = $('#art-wrap'), tok = ++S._atok;
  if (a.ctl) a.ctl.abort();
  a.ctl = new AbortController();
  wrap.classList.add('is-loading');
  try {
    const d = await api(`/evidence/${S.ev}/tables/${encodeURIComponent(a.kind)}/rows?` + rowsQuery({ cols: visibleCols().concat(['extractor_id']).join(',') }), { signal: a.ctl.signal });
    if (tok !== S._atok) return;
    a.rows = d.rows; a.total = d.total; a.capped = d.total_capped; a.ms = d.ms; a.shown = d.columns.filter((c) => c !== 'extractor_id' || !S.art.hidden.has('extractor_id'));
    wrap.classList.remove('is-loading');
    drawArtifactTable();
  } catch (e) {
    if (e.name === 'AbortError' || tok !== S._atok) return;
    wrap.classList.remove('is-loading');
    wrap.replaceChildren(emptyFor(e));
    $('#art-pager').replaceChildren();
  }
}

function fmtCell(c, v) {
  const m = colMeta(c) || { kind: 'text' };
  if (v == null) return h('span', { class: 'null' }, '—');
  if (m.kind === 'bool') return h('span', { class: v ? 'yes' : 'no', title: String(v) }, v ? '✓' : '✗');
  const s = typeof v === 'object' ? JSON.stringify(v) : String(v);
  return s.length >= 600 && m.kind === 'text' ? s + '…' : s;
}

function drawArtifactTable() {
  const a = S.art, wrap = $('#art-wrap'), rows = a.rows;
  const cols = a.shown || [];
  if (!rows.length) wrap.replaceChildren(empty(t('art.none')));
  else {
    const monoKinds = new Set(['hex', 'big', 'int', 'float', 'time']);
    wrap.replaceChildren(h('table', { class: 'grid' },
      h('thead', null, h('tr', null, cols.map((c) => h('th', { 'aria-sort': a.sortKey === c ? (a.sortDir > 0 ? 'ascending' : 'descending') : 'none', title: colHelp(c) },
        h('span', { class: 'th-wrap' },
          h('button', { type: 'button', class: 'th-btn', onclick: () => { if (a.sortKey === c) a.sortDir = -a.sortDir; else { a.sortKey = c; a.sortDir = 1; } a.offset = 0; drawFilterChips(); loadArtifactPage(); } }, colLabel(c) + (a.sortKey === c ? (a.sortDir > 0 ? ' ↑' : ' ↓') : '')),
          h('button', { type: 'button', class: 'th-menu', 'aria-label': t('ex.filter'), onclick: (e) => openColPop(c, e.currentTarget) }, '▾')))))),
      h('tbody', null, rows.map((r) => h('tr', { tabindex: 0, onclick: () => openArtifactRow(r), onkeydown: (e) => { if (e.key === 'Enter') openArtifactRow(r); } },
        cols.map((c) => {
          const v = r[c], m = colMeta(c) || { kind: 'text' };
          if (PID_KEYS.has(c) && v != null) return h('td', { class: 'is-mono' }, h('button', { type: 'button', class: 'pivot', title: t('ex.pivot'), onclick: (e) => { e.stopPropagation(); addFilter({ c, op: 'eq', v: String(v) }); } }, String(v)));
          return h('td', { class: monoKinds.has(m.kind) ? 'is-mono' : '', title: v == null ? '' : String(v) }, fmtCell(c, v));
        }))))));
  }
  const pages = a.capped || a.total > 1e6 ? null : Math.max(1, Math.ceil(a.total / a.limit)), page = Math.floor(a.offset / a.limit) + 1;
  const hasNext = rows.length === a.limit && (a.offset + a.limit < a.total || a.capped);
  put($('#art-pager'), h('span', null, t('art.rows', { n: nf.format(a.total) + (a.capped ? '+' : '') })), h('span', { class: 'cap' }, a.ms != null ? `${a.ms} ms` : null), h('span', { class: 'sp' }),
    h('span', null, pages ? t('art.page', { p: page, t: pages }) : `#${page}`),
    h('button', { class: 'btn btn-ghost btn-sm', type: 'button', disabled: page <= 1, onclick: () => { a.offset = Math.max(0, a.offset - a.limit); loadArtifactPage(); } }, t('art.prev')),
    h('button', { class: 'btn btn-ghost btn-sm', type: 'button', disabled: !hasNext, onclick: () => { a.offset += a.limit; loadArtifactPage(); } }, t('art.next')));
}

/* filters */
function addFilter(f) {
  S.art.filters = [...S.art.filters.filter((x) => !(x.c === f.c && x.op === f.op)), f];
  S.art.offset = 0; closePop(); drawFilterChips(); loadArtifactPage();
}
function drawFilterChips() {
  const a = S.art, box = $('#art-filters');
  box.classList.toggle('hidden', !a.filters.length);
  put(box, a.filters.map((f, i) => h('span', { class: 'fchip' }, h('b', null, colLabel(f.c)), ' ', t(OP_KEYS[f.op]), f.v !== undefined && f.v !== '' && f.op !== 'empty' && f.op !== 'notempty' ? ' ' : '', h('span', { class: 'ltr mono' }, f.op === 'empty' || f.op === 'notempty' ? '' : f.v),
    h('button', { type: 'button', 'aria-label': t('btn.clear'), onclick: () => { a.filters.splice(i, 1); a.offset = 0; drawFilterChips(); loadArtifactPage(); } }, '✕'))),
  a.filters.length > 1 ? h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => { a.filters = []; a.offset = 0; drawFilterChips(); loadArtifactPage(); } }, t('ex.clearall')) : null);
}

/* popovers: per-column menu and column picker */
function closePop() { const p = $('#art-pop'); if (p) p.classList.add('hidden'); S.art.popFor = null; }
function placePop(anchor) {
  const p = $('#art-pop'), host = p.parentElement.getBoundingClientRect(), r = anchor.getBoundingClientRect();
  p.classList.remove('hidden');
  const left = Math.min(Math.max(8, r.left - host.left), host.width - p.offsetWidth - 8);
  p.style.left = (document.documentElement.dir === 'rtl' ? Math.max(8, r.right - host.left - p.offsetWidth) : left) + 'px';
  p.style.top = Math.min(r.bottom - host.top + 6, host.height - 120) + 'px';
}
async function openColPop(c, anchor) {
  const a = S.art, p = $('#art-pop');
  if (a.popFor === c) { closePop(); return; }
  a.popFor = c;
  const m = colMeta(c) || { kind: 'text' };
  const op = h('select', { 'aria-label': 'operator' }, (m.kind === 'text' ? ['contains', 'eq', 'ne', 'empty', 'notempty'] : m.kind === 'bool' ? ['eq'] : ['eq', 'ne', 'gt', 'lt', 'contains', 'empty', 'notempty']).map((o) => h('option', { value: o }, t(OP_KEYS[o]))));
  const val = h('input', { type: 'text', class: 'ltr mono', autocomplete: 'off', spellcheck: 'false', placeholder: t('ex.value') });
  const apply = () => { const o = op.value; if ((o === 'empty' || o === 'notempty') || val.value.trim() !== '') addFilter({ c, op: o, v: val.value.trim() }); };
  val.addEventListener('keydown', (e) => { if (e.key === 'Enter') apply(); });
  const facets = h('div', { class: 'pop-facets' }, h('span', { class: 'muted' }, '…'));
  put(p, h('div', { class: 'pop-head' }, h('b', null, colLabel(c)), h('span', { class: 'muted ltr' }, c)), COLS[c] ? h('p', { class: 'pop-help' }, COLS[c][S.lang === 'ar' ? 3 : 2]) : null,
    h('div', { class: 'pop-row' },
      h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => { a.sortKey = c; a.sortDir = 1; a.offset = 0; closePop(); loadArtifactPage(); } }, '↑ ' + t('ex.sortasc')),
      h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => { a.sortKey = c; a.sortDir = -1; a.offset = 0; closePop(); loadArtifactPage(); } }, '↓ ' + t('ex.sortdesc'))),
    h('div', { class: 'pop-row' }, op, val, h('button', { class: 'btn btn-primary btn-sm', type: 'button', onclick: apply }, t('ex.apply'))),
    h('h4', null, t('ex.top')), facets);
  placePop(anchor); val.focus();
  try {
    const d = await api(`/evidence/${S.ev}/tables/${encodeURIComponent(a.kind)}/facet?` + new URLSearchParams({ column: c, ...(a.q.trim() ? { q: a.q.trim() } : {}), ...(a.filters.length ? { filters: JSON.stringify(a.filters) } : {}) }));
    if (a.popFor !== c) return;
    put(facets, d.values.length ? d.values.map((x) => h('button', { type: 'button', class: 'fv', onclick: () => addFilter({ c, op: x.v == null ? 'empty' : 'eq', v: x.v == null ? '' : String(x.v) }) }, h('span', { class: 'ltr' }, x.v == null ? '—' : String(x.v).slice(0, 60)), h('i', null, nf.format(x.n)))) : h('span', { class: 'muted' }, '—'));
  } catch (e) { put(facets, h('span', { class: 'muted' }, e.message)); }
}
function openColumnPicker(anchor) {
  const a = S.art, info = artInfo(), p = $('#art-pop');
  if (!info) return;
  if (a.popFor === '*cols') { closePop(); return; }
  a.popFor = '*cols';
  put(p, h('div', { class: 'pop-head' }, h('b', null, t('ex.columns'))),
    h('div', { class: 'pop-cols' }, info.columns.filter((c) => !c.internal).map((c) => h('label', { class: 'pc' },
      h('input', { type: 'checkbox', checked: a.hidden.has(c.name) ? null : true, onchange: (e) => { e.target.checked ? a.hidden.delete(c.name) : a.hidden.add(c.name); loadArtifactPage(); } }), h('span', null, colLabel(c.name), h('i', { class: 'ltr' }, c.name))))));
  placePop(anchor);
}

async function openArtifactRow(r) {
  const d = $('#art-drawer'), a = S.art;
  put(d, h('div', { class: 'dr-head' }, h('h3', { class: 'ltr' }, a.kind), h('button', { class: 'dr-close', type: 'button', 'aria-label': 'Close', onclick: () => d.classList.add('hidden') }, icon('close'))), h('p', { class: 'muted' }, '…'));
  d.classList.remove('hidden');
  let full = r;
  try { full = (await api(`/evidence/${S.ev}/tables/${encodeURIComponent(a.kind)}/row?` + new URLSearchParams({ f: r._f, n: String(r._n) }))).row; } catch { /* keep the page values */ }
  const pid = full.owner_pid ?? full.pid, eid = full.owner_entity_id || full.entity_id;
  const others = (a.tables || []).filter((x) => x.artifact_type !== a.kind);
  const dl = h('dl', { class: 'kv' });
  for (const [k, v] of Object.entries(full)) { if (v == null || v === '' || ['evidence_key', 'extractor_version', 'run_id'].includes(k)) continue; dl.append(h('dt', { title: colHelp(k) }, colLabel(k)), h('dd', null, typeof v === 'object' ? JSON.stringify(v) : String(v))); }
  put(d, h('div', { class: 'dr-head' }, h('h3', { class: 'ltr' }, a.kind), h('button', { class: 'dr-close', type: 'button', 'aria-label': 'Close', onclick: () => d.classList.add('hidden') }, icon('close'))), dl,
    pid != null && others.length ? [h('h3', { class: 'sub-h' }, `${t('ex.related')} · PID ${pid}`),
      h('div', { class: 'chips ltr' }, others.map((x) => h('button', { class: 'chip is-entity', type: 'button', onclick: () => { resetArt(x.artifact_type); S.art.filters = [{ c: 'owner_pid', op: 'eq', v: String(pid) }]; renderArtifacts(); } }, `${x.artifact_type} (${nf.format(x.rows)})`)))] : null,
    h('div', { class: 'drawer-actions' }, h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => copy(JSON.stringify(full, null, 2)) }, icon('copy'), t('art.json')),
      /^proc/.test(eid || '') ? h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => goGraphFor([eid]) }, icon('graph'), t('ex.openGraph')) : null));
}

async function exportCsv() {
  const a = S.art, info = artInfo();
  if (!info) return;
  try {
    const cols = info.columns.filter((c) => !c.internal).map((c) => c.name);
    const out = [];
    for (let off = 0; off < EXPORT_CAP; off += 500) {
      const d = await api(`/evidence/${S.ev}/tables/${encodeURIComponent(a.kind)}/rows?` + rowsQuery({ limit: '500', offset: String(off), cols: cols.join(',') }));
      out.push(...d.rows);
      if (d.rows.length < 500) break;
    }
    const esc = (v) => { let s = v == null ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
    const csv = '\ufeff' + [cols.join(','), ...out.map((r) => cols.map((c) => esc(r[c])).join(','))].join('\r\n');
    const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
    const link = h('a', { href: url, download: `${a.kind}.csv` });
    document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 2000);
    toast(t('ex.exported', { n: nf.format(out.length) }) + (out.length >= EXPORT_CAP ? ' · ' + t('ex.capped', { n: nf.format(EXPORT_CAP) }) : ''));
  } catch (e) { toast(e.message || t('msg.err'), true); }
}


/* ═══════════════ Attack story ═══════════════ */
const getIncidents = (k) => cached(k, 'incidents', () => api(`/evidence/${k}/incidents`));
const tacticName = (x) => t('ta.' + x);
function goStory(id) { S.story.sel = id || S.story.sel; S.story.tab = 'inc'; setView('story'); }

function stageStrip(stages, mini) {
  const on = new Set(stages);
  return h('ol', { class: 'kc' + (mini ? ' kc-mini' : ''), 'aria-label': t('st.stages') }, TACTICS.map((k) => h('li', { class: on.has(k) ? 'on' : '', title: tacticName(k) }, mini ? null : h('span', null, tacticName(k)))));
}

/* Plain, localized headline: stage list when the story is broad, else the plain name of the top finding's category. */
function incidentTitle(inc, findings) {
  if ((inc.stages || []).length >= 3) return t('st.title', { s: inc.stages.slice(0, 4).map(tacticName).join(' → ') + (inc.stages.length > 4 ? ' …' : '') });
  const f = (findings || []).find((x) => (inc.finding_ids || []).includes(x.finding_id));
  return f ? (CAT_TEXT[S.lang] || CAT_TEXT.en)[catOf(f.hypothesis_id)][0] : inc.title;
}

async function renderStory() {
  const tab = S.story.tab === 'time' ? 'time' : 'inc';
  $('#story-tabs').replaceChildren(...['inc', 'time'].map((k) => h('button', { type: 'button', role: 'tab', 'aria-pressed': tab === k ? 'true' : 'false', onclick: () => { S.story.tab = k; renderStory(); } }, t('story.' + k))));
  $('#story-hint').textContent = t('story.hint.' + tab);
  $('#story-inc').classList.toggle('hidden', tab !== 'inc');
  $('#story-time').classList.toggle('hidden', tab !== 'time');
  return tab === 'inc' ? renderIncidents() : renderTimelineTab();
}

async function renderIncidents() {
  const tok = ++S._tok, list = $('#inc-list'), det = $('#inc-detail');
  if (!S.ev) { list.replaceChildren(h('li', null, empty(t('ev.none')))); det.replaceChildren(); return; }
  let incs, findings;
  try { [incs, findings] = await Promise.all([getIncidents(S.ev), getFindings(S.ev).catch(() => [])]); }
  catch (e) { if (tok === S._tok) { list.replaceChildren(h('li', null, emptyFor(e))); det.replaceChildren(); } return; }
  if (tok !== S._tok) return;
  if (!incs.length) { list.replaceChildren(h('li', null, empty(t('st.none'), t('st.none.d')))); det.replaceChildren(); return; }
  if (!incs.some((i) => i.incident_id === S.story.sel)) S.story.sel = incs[0].incident_id;
  const pick = (id) => { S.story.sel = id; renderIncidents(); };
  list.replaceChildren(...incs.map((i) => h('li', { class: 'fitem s-' + sevOf(i.severity), role: 'option', tabindex: 0, 'aria-selected': i.incident_id === S.story.sel ? 'true' : 'false',
    onclick: () => pick(i.incident_id), onkeydown: (e) => { if (e.key === 'Enter') pick(i.incident_id); } },
  h('div', { class: 'fitem-title' }, incidentTitle(i, findings)), h('span', { class: 'fitem-score' }, fmtN(i.score)),
  h('div', { class: 'fitem-meta' }, stageStrip(i.stages, true), h('span', null, t('st.sum', { p: i.summary.processes, f: i.summary.findings, s: i.summary.signals, x: i.summary.patterns }).split(' · ')[0])))));
  const inc = incs.find((i) => i.incident_id === S.story.sel);
  det.replaceChildren(incidentDetail(inc, findings));
  det.scrollTop = 0;
}

function incidentDetail(inc, findings) {
  const sev = sevOf(inc.severity), sm = inc.summary || {}, parts = sm.score_parts || {};
  const root = h('div');
  root.append(h('div', { class: 'fd-head' },
    h('div', null, h('h1', null, incidentTitle(inc, findings)),
      h('div', { class: 'fd-id' }, sevPill(sev), h('span', null, t('st.sum', { p: sm.processes ?? 0, f: sm.findings ?? 0, s: sm.signals ?? 0, x: sm.patterns ?? 0 })),
        inc.start ? h('span', { class: 'ltr' }, t('st.span', { a: fmtTime(inc.start), b: fmtTime(inc.end) })) : null)),
    h('div', { class: 'fd-score s-' + sev }, h('b', null, fmtN(inc.score)), h('span', null, t('fd.score')))));
  root.append(h('p', { class: 'note' }, t('st.explain')));
  root.append(h('div', { class: 'fd-actions' },
    h('button', { class: 'btn btn-primary', type: 'button', onclick: () => goGraphFor(inc.entities, { title: incidentTitle(inc, findings), severity: inc.severity, chain: Object.entries(inc.labels || {}).map(([entity_id, label]) => ({ entity_id, label })) }) }, icon('graph'), t('btn.graph'))));
  root.append(h('section', { class: 'fd-sec' }, h('h2', null, t('st.stages')), stageStrip(inc.stages, false)));

  const live = ['findings', 'evidence', 'breadth', 'spread'].filter((k) => parts[k] != null);
  if (live.length) {
    const tot = live.reduce((s, k) => s + Math.max(0, parts[k]), 0) || 1, bar = h('div', { class: 'breakdown', role: 'img', 'aria-label': t('st.parts') });
    for (const k of live) { const d = h('div', { class: k === 'findings' ? 'bd-group' : k === 'breadth' ? 'bd-syn' : 'bd-prior' }, parts[k] / tot > 0.08 ? fmtN(parts[k]) : ''); d.style.flex = `${Math.max(parts[k], 0.1)} 1 0`; d.title = `${t('st.p.' + k)}: ${fmtN(parts[k])}`; bar.append(d); }
    root.append(h('section', { class: 'fd-sec' }, h('h2', null, t('st.parts')), bar, h('div', { class: 'bd-legend' }, live.map((k) => h('span', null, `${t('st.p.' + k)} ${fmtN(parts[k])}`)))));
  }

  const steps = h('ol', { class: 'chain story' });
  let lastKey = null;
  for (const e of inc.timeline || []) {
    const key = `${e.time}|${e.entity_id}`, head = key !== lastKey; lastKey = key;
    steps.append(h('li', { class: 'step ev-' + e.kind + (head ? ' head' : '') },
      h('span', { class: 'step-dot' }),
      h('div', null,
        head ? h('div', { class: 'step-role' }, h('span', { class: 'ltr' }, e.time ? fmtTime(e.time) : t('st.time.none')), h('button', { class: 'chip is-entity ltr', type: 'button', onclick: () => goGraphFor([e.entity_id]) }, e.label)) : null,
        h('div', { class: 'step-sum' }, h('span', { class: 'kind' }, t(e.kind === 'process_start' ? 'st.started' : e.kind === 'pattern' ? 'st.pattern' : 'st.seen')), ' ', e.text),
        e.tactic ? h('div', { class: 'step-ent' }, tacticName(e.tactic)) : null),
      h('span', { class: 'step-w' }, e.weight ? '+' + fmtN(e.weight) : '')));
  }
  root.append(h('section', { class: 'fd-sec' }, h('h2', null, t('st.what'), h('span', { class: 'tag' }, (inc.timeline || []).length)), steps));

  const fs = (inc.finding_ids || []).map((id) => (findings || []).find((f) => f.finding_id === id)).filter(Boolean);
  if (fs.length) root.append(h('section', { class: 'fd-sec' }, h('h2', null, t('st.findings')), h('ul', { class: 'nb-list' }, fs.map((f) => h('li', { onclick: () => goFinding(f.finding_id) }, h('span', { class: 'dot s-' + sevOf(f.severity) }), f.title || f.hypothesis_id, h('span', { class: 'nb-k' }, fmtN(f.score)))))));
  return root;
}

/* full timeline (every timestamp in the image) */
async function renderTimelineTab() {
  const tok = ++S._tok, tl = S.story.tl, box = $('#tl-list');
  $('#tl-search-icon').replaceChildren(icon('search'));
  $('#tl-flagged').replaceChildren(t('tl.flagged')); $('#tl-flagged').setAttribute('aria-pressed', String(tl.flagged));
  $('#tl-search').value = tl.q;
  if (!S.ev) { box.replaceChildren(empty(t('ev.none'))); return; }
  const p = new URLSearchParams({ limit: String(tl.limit), offset: String(tl.offset) });
  if (tl.q.trim()) p.set('q', tl.q.trim());
  if (tl.kind) p.set('kinds', tl.kind);
  if (tl.flagged) p.set('only_flagged', 'true');
  box.classList.add('is-loading');
  let d;
  try { d = await api(`/evidence/${S.ev}/timeline?` + p); } catch (e) { if (tok === S._tok) { box.classList.remove('is-loading'); box.replaceChildren(emptyFor(e)); } return; }
  if (tok !== S._tok) return;
  box.classList.remove('is-loading');
  const kinds = ['', ...(d.sources || []).map((s) => ({ process: 'process_start', userassist: 'program_run', shimcache: 'file_seen', kernel_module: 'module_timestamp' })[s])];
  $('#tl-kinds').replaceChildren(...kinds.map((k) => h('button', { type: 'button', 'aria-pressed': (tl.kind || '') === k ? 'true' : 'false', onclick: () => { tl.kind = k; tl.offset = 0; renderTimelineTab(); } }, k ? t('tl.' + k) : t('tl.all'))));
  const max = Math.max(1, ...(d.buckets || [0]));
  $('#tl-density').replaceChildren(...(d.buckets || []).map((n) => { const b = h('i'); b.style.height = Math.max(2, (n / max) * 100) + '%'; return b; }));
  put($('#tl-range'), d.range ? `${fmtTime(d.range.min)}  →  ${fmtTime(d.range.max)}` : null);
  if (!d.events.length) box.replaceChildren(empty(t('tl.none')));
  else box.replaceChildren(h('table', { class: 'grid' }, h('tbody', null, d.events.map((e) => h('tr', { class: e.flagged ? 'flag' : '', tabindex: 0, onclick: () => { if (e.entity_id) goGraphFor([e.entity_id]); } },
    h('td', { class: 'is-mono' }, fmtTime(e.t)), h('td', null, h('span', { class: 'tag' }, t('tl.' + e.kind))), h('td', null, e.label || '—'), h('td', { class: 'is-mono', title: e.detail || '' }, e.detail || ''), h('td', { class: 'is-mono' }, e.pid ?? ''))))));
  const page = Math.floor(tl.offset / tl.limit) + 1, pages = Math.max(1, Math.ceil(d.total / tl.limit));
  put($('#tl-pager'), h('span', null, t('tl.rows', { n: nf.format(d.total) })), h('span', { class: 'sp' }), h('span', null, t('art.page', { p: page, t: pages })),
    h('button', { class: 'btn btn-ghost btn-sm', type: 'button', disabled: page <= 1, onclick: () => { tl.offset = Math.max(0, tl.offset - tl.limit); renderTimelineTab(); } }, t('art.prev')),
    h('button', { class: 'btn btn-ghost btn-sm', type: 'button', disabled: page >= pages, onclick: () => { tl.offset += tl.limit; renderTimelineTab(); } }, t('art.next')));
}

/* ═══════════════ Custody ═══════════════ */
async function renderCustody() {
  const tok = ++S._tok, ol = $('#chain'), vb = $('#verify');
  let entries;
  try { entries = await api('/custody'); } catch (e) { ol.replaceChildren(emptyFor(e)); vb.className = 'verify bad'; vb.replaceChildren(icon('alert'), t('cu.bad')); return; }
  if (tok !== S._tok) return;
  const n = S.meta && S.meta.custody_entries != null ? S.meta.custody_entries : entries.length;
  vb.className = 'verify ok'; vb.replaceChildren(icon('verified'), t('cu.ok', { n: nf.format(n) }));
  ol.replaceChildren(...entries.slice().reverse().map((e) => h('li', { class: 'link' },
    h('div', { class: 'link-n' }, h('b', null, e.seq)),
    h('div', { class: 'link-body' },
      h('div', { class: 'link-top' }, h('span', { class: 'link-action' }, e.action), h('span', { class: 'link-actor' }, e.actor || 'system'), h('span', { class: 'link-time' }, fmtTime(e.ts))),
      e.details && Object.keys(e.details).length ? kv(e.details) : null,
      h('div', { class: 'link-hash ltr' },
        h('span', null, t('cu.hash') + ' ', h('button', { type: 'button', title: e.hash, onclick: () => copy(e.hash) }, String(e.hash || '').slice(0, 14))),
        h('span', null, t('cu.prev') + ' ', h('button', { type: 'button', title: e.prev_hash, onclick: () => copy(e.prev_hash) }, String(e.prev_hash || '').slice(0, 14))))))));
}

/* ═══════════════ job polling & actions ═══════════════ */
let pollTimer = 0;
async function poll() {
  clearTimeout(pollTimer);
  try {
    const j = await api('/jobs/current');
    const prev = S.job.status;
    S.job = { ...j, progress: j.progress || [] };
    renderJob();
    if (S.view === 'overview') renderRunlog();
    if (prev === 'running' && j.status !== 'running') onJobEnd(j);
  } catch { /* transient */ }
  pollTimer = setTimeout(poll, S.job.status === 'running' ? 1200 : 5000);
}
function onJobEnd(j) {
  S.cache.clear(); S.art.full = new Map();
  if (j.status === 'done') toast(t('msg.done', { n: j.findings ?? 0 }));
  else if (j.status === 'error') toast(`${t('job.error')}: ${j.error || ''}`, true);
  buildChrome(); renderView();
}

async function startAnalysis() {
  try {
    await api('/analyze', { method: 'POST', body: JSON.stringify({ evidence: S.ev, budget_seconds: +$('#an-budget').value || 600, extractor_timeout: +$('#an-timeout').value || 300 }) });
    S.job = { status: 'running', progress: [] };
    toast(t('msg.started')); renderJob(); if (S.view === 'overview') renderRunlog();
    poll();
  } catch (e) { toast(e.message || t('msg.err'), true); }
}

async function registerEvidence() {
  try {
    const host = $('#reg-host').value.trim();
    const r = await api('/evidence', { method: 'POST', body: JSON.stringify({ path: $('#reg-path').value.trim(), kind: $('#reg-kind').value, host_id: host || null }) });
    S.evs = await api('/evidence'); S.ev = r.cache_key; sstore('dfp.ev', S.ev);
    S.meta = await api('/case').catch(() => S.meta);
    toast(t('msg.added')); refreshAll();
  } catch (e) { toast(e.message || t('msg.err'), true); }
}

function wire() {
  $('#ev-select').addEventListener('change', (e) => { S.ev = e.target.value || null; sstore('dfp.ev', S.ev || ''); S.fsel = null; refreshAll(); });
  $('#btn-register').addEventListener('click', () => $('#dlg-register').showModal());
  $('#btn-register-2').addEventListener('click', () => $('#dlg-register').showModal());
  $('#btn-analyze').addEventListener('click', () => { if (!S.ev) { toast(t('msg.noev'), true); return; } $('#dlg-analyze').showModal(); });
  for (const [id, fn] of [['dlg-register', registerEvidence], ['dlg-analyze', startAnalysis]]) {
    const d = $('#' + id);
    d.addEventListener('close', () => { const ok = d.returnValue === 'ok'; d.returnValue = ''; if (ok) fn(); });
    d.addEventListener('click', (e) => { if (e.target === d) d.close(); });
  }
  $('#btn-theme').addEventListener('click', () => {
    S.theme = S.theme === 'dark' ? 'light' : 'dark'; store('dfp.theme', S.theme);
    document.documentElement.dataset.theme = S.theme; buildChrome();
    for (const g of [gv, miniGV]) if (g) g.refreshTheme();
  });
  $('#btn-lang').addEventListener('click', () => {
    S.lang = S.lang === 'ar' ? 'en' : 'ar'; store('dfp.lang', S.lang);
    applyI18n(); refreshAll(); buildGraphChrome();
    if (gv) gv.fit(true);
  });
  let tlTimer = 0;
  $('#tl-search').addEventListener('input', (e) => { S.story.tl.q = e.target.value; S.story.tl.offset = 0; clearTimeout(tlTimer); tlTimer = setTimeout(renderTimelineTab, 350); });
  $('#tl-flagged').addEventListener('click', () => { S.story.tl.flagged = !S.story.tl.flagged; S.story.tl.offset = 0; renderTimelineTab(); });
  $('#find-search').addEventListener('input', (e) => { S.fq = e.target.value; drawFindings(); });
  let artTimer = 0;
  $('#art-search').addEventListener('input', (e) => { S.art.q = e.target.value; S.art.offset = 0; clearTimeout(artTimer); artTimer = setTimeout(loadArtifactPage, 350); });
  $('#art-cols').addEventListener('click', (e) => { e.stopPropagation(); openColumnPicker(e.currentTarget); });
  $('#art-labels').addEventListener('click', () => { S.art.friendly = !S.art.friendly; renderCase(); });
  document.addEventListener('pointerdown', (e) => { if (!e.target.closest('#art-pop, .th-menu, #art-cols')) closePop(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closePop(); });
  $('#art-export').addEventListener('click', exportCsv);
  $('#art-size').addEventListener('change', (e) => { S.art.limit = +e.target.value; S.art.offset = 0; loadArtifactPage(); });
  $('#flist').addEventListener('keydown', (e) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    e.preventDefault();
    const list = filteredFindings(), i = list.findIndex((f) => f.finding_id === S.fsel), n = list[i + (e.key === 'ArrowDown' ? 1 : -1)];
    if (n) { S.fsel = n.finding_id; drawFindings(); const el = $(`.fitem[data-id="${CSS.escape(n.finding_id)}"]`); if (el) el.focus(); }
  });
  document.addEventListener('keydown', (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey || /^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement.tagName) || document.querySelector('dialog[open]')) return;
    const i = '123456'.indexOf(e.key);
    if (i >= 0) setView(VIEWS[i]);
    else if (e.key === '/') {
      const box = { findings: '#find-search', graph: '#g-search', story: S.story.tab === 'time' ? '#tl-search' : null, case: S.caseTab === 'expert' ? '#art-search' : null }[S.view];
      if (box) { e.preventDefault(); $(box).focus(); }
    }
  });
}

async function boot() {
  applyI18n(); buildChrome(); wire();
  $$('.page').forEach((p) => p.classList.toggle('hidden', p.dataset.page !== 'overview'));
  if (!token) banner(t('msg.token'), true);
  try {
    [S.meta, S.evs] = await Promise.all([api('/case'), api('/evidence')]);
    const saved = sstore('dfp.ev');
    S.ev = (S.evs.find((e) => e.cache_key === saved) || S.evs[0] || {}).cache_key || null;
    // Load and show persistent extractor failures
    if (S.meta && S.meta.name) {
      try {
        const failures = await api(`/case/${encodeURIComponent(S.meta.name)}/failures`);
        if (failures && failures.length) {
          const msgs = failures.map(f => `${f.extractor}: ${f.error}`).join('; ');
          banner(`Extractor failures: ${msgs}`, true);
        }
      } catch { /* ignore */ }
    }
  } catch { /* banner already shown for 401 */ }
  buildChrome(); renderTopbar();
  await poll();
  const v = sstore('dfp.view');
  setView(VIEWS.includes(v) ? v : 'overview');
}
boot();
