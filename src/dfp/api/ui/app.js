'use strict';
/* DFP Forensic Workbench UI.
 * Security rules: every string from the server is untrusted -> DOM is built strictly with
 * createElement and textContent only (no HTML injection, no inline styles/scripts; see CSP).
 * Bilingual: English (LTR) + Arabic (RTL). Dark (Obsidian Lab) + Light (Clinical Daylight). */

/* ═══════════════ i18n ═══════════════ */
const I18N = {
  en: {
    'brand.sub': 'Forensic Workbench',
    'nav.overview': 'Overview', 'nav.case': 'Plain summary', 'nav.story': 'Attack story',
    'nav.findings': 'Findings', 'nav.graph': 'Graph', 'nav.artifacts': 'Artifacts', 'nav.custody': 'Custody',
    'btn.analyze': 'Analyze', 'btn.register': 'Add evidence', 'btn.cancel': 'Cancel', 'btn.start': 'Start analysis',
    'btn.report': 'Report', 'btn.graph': 'Show in graph', 'btn.select': 'Select', 'btn.copy': 'Copy',
    'btn.artifacts': 'View artifacts', 'btn.finding': 'Open finding', 'btn.clear': 'Clear', 'btn.cmd': 'Quick jump',
    'job.idle': 'Idle', 'job.running': 'Analyzing', 'job.done': 'Analysis complete', 'job.error': 'Analysis failed',
    'ov.sev': 'Findings & ATT&CK coverage', 'ov.tactics': 'ATT&CK tactics hit', 'ov.top': 'Highest scoring',
    'ov.run': 'Analysis telemetry', 'ov.art': 'Artifacts extracted', 'ov.ev': 'Registered evidence',
    'ov.viewall': 'All findings', 'ov.explore': 'Explore tables', 'ov.graph.hint': 'Click to open full graph',
    'ov.t.none': 'No evidence registered', 'ov.l.none': 'Register a read-only memory image or disk image to begin the investigation.',
    'ov.map.title': 'Forensic pipeline', 'ov.map.source': 'Read-only evidence', 'ov.map.artifacts': 'Immutable Parquet',
    'ov.map.tree': 'Entity & process graph', 'ov.map.findings': 'Evidence-backed findings',
    'ov.t.ready': 'Evidence ready to analyze', 'ov.l.ready': 'Run analysis to extract memory or disk artifacts, build the entity graph, and evaluate attack hypotheses.',
    'ov.t.high1': 'One high-severity finding', 'ov.t.high': '{n} high-severity findings', 'ov.t.clean': 'No high-severity findings',
    'ov.l.found': 'Across {p} processes, {e} endpoints, and {f} file nodes. Inspect relationships in the graph or review ranked findings.',
    'kpi.proc': 'Processes', 'kpi.end': 'Endpoints', 'kpi.file': 'Files', 'kpi.rel': 'Relations', 'kpi.find': 'Findings',
    'ov.nolog': 'No analysis has run in this session.', 'ov.noart': 'No artifacts yet. Run an analysis.', 'ov.nofind': 'Nothing scored above the reporting threshold.',
    'sev.high': 'High', 'sev.medium': 'Medium', 'sev.low': 'Low', 'sev.all': 'All',
    'ph.search-findings': 'Search findings, hypotheses, entities…', 'ph.search-signals': 'Search signals, entities, summaries…',
    'ph.search-graph': 'Find process, PID, IP, or file…', 'ph.search-art': 'Search all rows of this table…',
    'ph.search-types': 'Filter artifact types…', 'ph.search-custody': 'Filter custody log by action, actor, or details…',
    'ph.cmd': 'Jump to a view, finding, artifact table, or evidence…',
    'fd.tab.hyps': 'Hypotheses & findings', 'fd.tab.sigs': 'Raw SQL signals',
    'fd.hint.hyps': 'Correlated detections backed by weighted evidence chains and baseline checks.',
    'fd.hint.sigs': 'Every individual SQL signal fired across artifacts, including low-weight observations.',
    'fd.score': 'score', 'fd.breakdown': 'Score construction', 'fd.chain': 'Evidence chain', 'fd.entities': 'Involved entities',
    'fd.missing': 'Not observed — would raise confidence', 'fd.benign': 'Possible benign explanations', 'fd.attack': 'ATT&CK techniques',
    'fd.cluster': 'Same finding on {n} entities', 'fd.baseline': 'Matches baseline', 'fd.prior': 'Prior', 'fd.groups': 'Signal groups', 'fd.synergy': 'Relations',
    'fd.counted': 'counted', 'fd.notcounted': 'not counted · same group', 'fd.pick': 'Select a finding to inspect its evidence chain.',
    'fd.none': 'No findings', 'fd.none.d': 'Nothing scored above the reporting threshold, or no analysis has run yet.',
    'fd.relations': '{n} relations satisfied', 'fd.note': 'Scores are uncalibrated relative rankings, not probabilities.',
    'fd.formula': 'prior {p} + groups {g} + relations {s}',
    'sig.none': 'No signals fired', 'sig.none.d': 'Run an analysis or clear your filters to inspect raw SQL signals.',
    'sig.col.id': 'Signal', 'sig.col.grp': 'Group', 'sig.col.w': 'Weight', 'sig.col.ent': 'Entity', 'sig.col.sum': 'Summary',
    'gr.3d': '3D', 'gr.2d': '2D', 'gr.tree': 'Tree', 'gr.rotate': 'Auto-rotate', 'gr.fit': 'Fit to view',
    'gr.threats': 'Focus on threats', 'gr.labels': 'Toggle labels',
    'gr.proc': 'Process', 'gr.end': 'Remote endpoint', 'gr.file': 'Disk file', 'gr.flag': 'Flagged by finding',
    'gr.parent': 'Parent → child', 'gr.conn': 'Network connection', 'gr.handle': 'Process handle', 'gr.fileops': 'Exec / file I/O',
    'gr.empty': 'No graph yet', 'gr.empty.d': 'Run an analysis to build the entity and process graph.',
    'gr.nodes': '{n} nodes', 'gr.edges': '{e} edges',
    'gr.hint': 'Drag to orbit · Scroll to zoom · Double-click to focus',
    'gr.hint2': 'Drag to pan · Scroll to zoom · Double-click to focus',
    'gr.pid': 'PID', 'gr.path': 'Image path', 'gr.id': 'Entity', 'gr.kind': 'Kind',
    'gr.links': 'Connections', 'gr.findings': 'Findings on this entity', 'gr.focus': 'Entities from this finding',
    'rel.parent': 'parent', 'rel.child': 'child', 'rel.conn': 'connects to', 'rel.handle': 'handle to',
    'rel.handled': 'handle from', 'rel.exec': 'executed from', 'rel.read': 'reads', 'rel.wrote': 'writes',
    'art.types': 'Artifact tables', 'art.pick': 'Choose an artifact table', 'art.none': 'No matching rows',
    'art.rows': '{n} rows', 'art.page': 'Page {p} of {t}', 'art.prev': 'Previous', 'art.next': 'Next', 'art.json': 'Copy as JSON',
    'cu.title': 'Chain of custody', 'cu.lede': 'Every action on this case is appended to a hash-linked log. Modifying any entry breaks verification.',
    'cu.ok': 'Hash chain verified · {n} entries', 'cu.bad': 'Chain verification failed',
    'cu.pill.ok': 'Custody OK ({n})', 'cu.pill.bad': 'Custody broken',
    'reg.title': 'Add evidence', 'reg.lede': 'Register a read-only file on this machine. It is hashed and recorded in the custody log.',
    'reg.path': 'File path', 'reg.path-ph': 'C:\\cases\\host01\\memory.raw', 'reg.kind': 'Type', 'reg.host': 'Host ID (optional)',
    'an.title': 'Run analysis', 'an.lede': 'Extracts artifacts, builds the entity graph, runs SQL signals, and evaluates hypotheses within the time budget.',
    'an.budget': 'Time budget (seconds)', 'an.timeout': 'Per-extractor timeout (seconds)',
    'ev.size': 'Size', 'ev.added': 'Added', 'ev.hashing': 'hashing…', 'ev.none': 'No evidence registered',
    'ev.none.d': 'Add a memory image or disk image to start.', 'ev.active': 'Active',
    'msg.busy': 'An analysis is currently running. Results will appear when it completes.',
    'msg.token': 'Open the access URL printed by “dfp serve” — this page has no session token.',
    'msg.started': 'Analysis started', 'msg.done': 'Analysis complete · {n} findings', 'msg.added': 'Evidence registered',
    'msg.copied': 'Copied to clipboard', 'msg.err': 'Something went wrong', 'msg.noev': 'Add evidence first',
    'run.failed': 'failed', 'run.skipped': 'skipped', 'aria.theme': 'Switch theme', 'aria.lang': 'Switch language',
    'cu.hash': 'hash', 'cu.prev': 'prev',
    'case.hint.simple': 'Plain-language assessment for incident leads and non-experts.',
    'sm.run.t': 'No analysis has been run yet', 'sm.run.d': 'Run the analysis and this page will explain, in plain words, whether the system shows signs of an attack.',
    'sm.run.b': 'Run analysis',
    'sm.v.high': 'This system shows serious signs of an attack', 'sm.v.medium': 'This system shows suspicious activity',
    'sm.v.low': 'Only minor oddities were found', 'sm.v.none': 'No signs of an attack were found',
    'sm.v.high.d': 'Multiple independent clues point the same way. Treat the system as potentially compromised until an investigator verifies otherwise.',
    'sm.v.medium.d': 'Unusual activity occurred that could indicate an intrusion or uncommon legitimate software. Worth a closer look.',
    'sm.v.low.d': 'The items below are typically low-risk or benign anomalies. No immediate emergency action is indicated.',
    'sm.v.none.d': 'Automated checks did not match known attack patterns. This does not guarantee the system is clean.',
    'sm.incomplete': 'Heads up: {n} extraction/analysis step(s) failed or hit a timeout, so results may be partial. Check the telemetry log for details.',
    'sm.caveat': 'Automated triage assessment — not definitive proof. Have a forensic analyst confirm critical findings.',
    'sm.counts': '{s} serious · {m} worth checking · {l} minor',
    'sm.scope': 'Analyzed {p} processes and {e} external endpoints.',
    'sm.found': 'What was found', 'sm.means': 'What it means', 'sm.todo': 'Recommended action',
    'sm.who': 'Programs involved', 'sm.why': 'Technical clues observed', 'sm.harmless': 'Could be benign if',
    'sm.tech': 'Inspect finding', 'sm.times': '{n} related alerts', 'sm.now': 'Immediate next steps', 'sm.gloss': 'Forensic glossary',
    'sm.lvl.high': 'Serious', 'sm.lvl.medium': 'Worth checking', 'sm.lvl.low': 'Minor',
    'sm.conf.high': 'Strong indicators', 'sm.conf.medium': 'Moderate indicators', 'sm.conf.low': 'Weak indicators',
    'sm.now.high.1': 'Isolate the machine from the network, but keep it powered on to preserve volatile memory.',
    'sm.now.high.2': 'Escalate to your security team or incident responder and export the technical report.',
    'sm.now.high.3': 'Do not sign in to sensitive accounts from this host; rotate credentials from a clean device.',
    'sm.now.medium.1': 'Have a forensic analyst inspect the items marked “Worth checking”.',
    'sm.now.medium.2': 'Preserve the current evidence state until investigation completes.',
    'sm.now.low.1': 'No urgent containment needed. Review these anomalies during routine triage.',
    'sm.now.none.1': 'No automated alerts fired. If suspicion remains, inspect the raw artifacts manually.',
    'g.process': ['Process', 'A program currently executing in memory.'],
    'g.memory': ['Memory image', 'A point-in-time capture of volatile RAM, where fileless malware and active network state live.'],
    'g.malware': ['Malware', 'Software designed to harm, spy on, or gain unauthorized control of a system.'],
    'g.c2': ['Command & Control (C2)', 'An external server controlled by an attacker to issue commands or receive stolen data.'],
    'g.inject': ['Code injection', 'Inserting hidden executable code into the memory of a legitimate process.'],
    'g.persist': ['Persistence', 'Mechanisms attackers use so malicious code survives system reboots.'],
    'ex.export': 'Export CSV', 'ex.what': 'What it is', 'ex.look': 'What to look for',
    'ex.related': 'Same process in other tables', 'ex.pivot': 'Filter by this value',
    'ex.capped': 'first {n} rows only', 'ex.openGraph': 'Open in graph',
    'ex.labels.friendly': 'Friendly names', 'ex.labels.raw': 'Raw names', 'ex.columns': 'Columns',
    'ex.filter': 'Filter', 'ex.sortasc': 'Sort A→Z', 'ex.sortdesc': 'Sort Z→A', 'ex.apply': 'Apply', 'ex.clearall': 'Clear all',
    'ex.top': 'Most common values', 'ex.contains': 'contains', 'ex.eq': 'is', 'ex.ne': 'is not',
    'ex.gt': 'greater than', 'ex.lt': 'less than', 'ex.empty': 'is empty', 'ex.notempty': 'is not empty', 'ex.value': 'value',
    'ex.from': 'Produced by', 'ex.exported': 'Exported {n} rows', 'msg.net': 'Cannot reach the DFP server. Is “dfp serve” running?',
    'story.inc': 'Correlated incidents', 'story.time': 'Unified timeline',
    'story.hint.inc': 'Findings, weak signals, and entity relationships joined into multi-stage intrusion stories.',
    'story.hint.time': 'Every timestamp recovered from memory and disk artifacts, merged in UTC chronological order.',
    'ph.search-tl': 'Search timeline events, labels, or details…',
    'tl.start-ph': 'Start UTC (ISO)', 'tl.end-ph': 'End UTC (ISO)',
    'st.none': 'No correlated incidents', 'st.none.d': 'No multi-step operations were linked. Individual detections appear under Findings.',
    'st.title': 'Multi-stage intrusion: {s}', 'st.stages': 'ATT&CK stages covered', 'st.what': 'Chronological storyline', 'st.parts': 'Score components',
    'st.sum': '{p} processes · {f} findings · {s} signals · {x} cross-signal patterns', 'st.noparts': 'none',
    'st.p.findings': 'Strongest findings', 'st.p.evidence': 'Independent evidence', 'st.p.breadth': 'Stage breadth', 'st.p.spread': 'Process spread',
    'st.started': 'started', 'st.seen': 'observed', 'st.pattern': 'cross-signal pattern', 'st.entities': 'Involved', 'st.findings': 'Linked findings', 'st.time.none': 'no timestamp',
    'st.span': 'Spans {a} → {b}', 'st.explain': 'Events are linked via process lineage, shared external endpoints, or cross-process handles.',
    'tl.all': 'All kinds', 'tl.flagged': 'Flagged entities only', 'tl.rows': '{n} events', 'tl.none': 'No timestamps match your filters.',
    'tl.process_start': 'Process start', 'tl.program_run': 'Program run', 'tl.file_seen': 'Shimcache file', 'tl.module_timestamp': 'Module time',
    'sm.story': 'Attack stories', 'sm.story.d': 'Multiple separate clues were connected into one operation.', 'sm.story.open': 'View attack story',
    'ta.initial-access': 'Initial access', 'ta.execution': 'Execution', 'ta.persistence': 'Persistence', 'ta.privilege-escalation': 'Privilege escalation',
    'ta.defense-evasion': 'Defense evasion', 'ta.credential-access': 'Credential access', 'ta.discovery': 'Discovery', 'ta.lateral-movement': 'Lateral movement',
    'ta.collection': 'Collection', 'ta.command-and-control': 'Command & control', 'ta.exfiltration': 'Exfiltration', 'ta.impact': 'Impact',
  },
  ar: {
    'brand.sub': 'منصة التحقيق الجنائي',
    'nav.overview': 'نظرة عامة', 'nav.case': 'ملخص مبسّط', 'nav.story': 'قصة الهجوم',
    'nav.findings': 'النتائج', 'nav.graph': 'الرسم', 'nav.artifacts': 'المصنوعات', 'nav.custody': 'الحيازة',
    'btn.analyze': 'تحليل', 'btn.register': 'إضافة دليل', 'btn.cancel': 'إلغاء', 'btn.start': 'ابدأ التحليل',
    'btn.report': 'التقرير', 'btn.graph': 'عرض في الرسم', 'btn.select': 'اختيار', 'btn.copy': 'نسخ',
    'btn.artifacts': 'عرض المصنوعات', 'btn.finding': 'فتح النتيجة', 'btn.clear': 'مسح', 'btn.cmd': 'انتقال سريع',
    'job.idle': 'خامل', 'job.running': 'جارٍ التحليل', 'job.done': 'اكتمل التحليل', 'job.error': 'فشل التحليل',
    'ov.sev': 'النتائج وتغطية ATT&CK', 'ov.tactics': 'تكتيكات ATT&CK المرصودة', 'ov.top': 'الأعلى درجة',
    'ov.run': 'سجل التحليل', 'ov.art': 'المصنوعات المستخرجة', 'ov.ev': 'الأدلة المسجلة',
    'ov.viewall': 'كل النتائج', 'ov.explore': 'استعراض الجداول', 'ov.graph.hint': 'انقر لفتح الرسم الكامل',
    'ov.t.none': 'لا يوجد دليل مسجّل', 'ov.l.none': 'سجّل صورة ذاكرة أو قرص للقراءة فقط لبدء التحقيق.',
    'ov.map.title': 'مسار التحقيق الجنائي', 'ov.map.source': 'دليل للقراءة فقط', 'ov.map.artifacts': 'مصنوعات Parquet غير قابلة للتعديل',
    'ov.map.tree': 'رسم الكيانات والعمليات', 'ov.map.findings': 'نتائج مدعومة بالأدلة',
    'ov.t.ready': 'الدليل جاهز للتحليل', 'ov.l.ready': 'شغّل التحليل لاستخراج مصنوعات الذاكرة أو القرص وبناء الرسم وتقييم فرضيات الهجوم.',
    'ov.t.high1': 'نتيجة واحدة عالية الخطورة', 'ov.t.high': '{n} نتائج عالية الخطورة', 'ov.t.clean': 'لا توجد نتائج عالية الخطورة',
    'ov.l.found': 'عبر {p} عملية و{e} وجهة بعيدة و{f} ملفاً. افحص العلاقات في الرسم أو راجع النتائج المرتّبة.',
    'kpi.proc': 'العمليات', 'kpi.end': 'الوجهات', 'kpi.file': 'الملفات', 'kpi.rel': 'العلاقات', 'kpi.find': 'النتائج',
    'ov.nolog': 'لم يُشغَّل أي تحليل في هذه الجلسة.', 'ov.noart': 'لا توجد مصنوعات بعد. شغّل تحليلاً.', 'ov.nofind': 'لا شيء تجاوز عتبة الإبلاغ.',
    'sev.high': 'عالية', 'sev.medium': 'متوسطة', 'sev.low': 'منخفضة', 'sev.all': 'الكل',
    'ph.search-findings': 'ابحث في النتائج أو الفرضيات أو الكيانات…', 'ph.search-signals': 'ابحث في الإشارات أو الكيانات أو الملخصات…',
    'ph.search-graph': 'ابحث عن عملية أو PID أو عنوان أو ملف…', 'ph.search-art': 'ابحث في كل صفوف هذا الجدول…',
    'ph.search-types': 'تصفية أنواع المصنوعات…', 'ph.search-custody': 'تصفية سجل الحيازة حسب الإجراء أو الفاعل…',
    'ph.cmd': 'انتقل إلى صفحة أو نتيجة أو جدول مصنوعات أو دليل…',
    'fd.tab.hyps': 'الفرضيات والنتائج', 'fd.tab.sigs': 'إشارات SQL الخام',
    'fd.hint.hyps': 'اكتشافات مترابطة مدعومة بسلاسل أدلة موزونة وفحوص خط الأساس.',
    'fd.hint.sigs': 'كل إشارة SQL فردية أُطلقت عبر المصنوعات، بما فيها الملاحظات منخفضة الوزن.',
    'fd.score': 'الدرجة', 'fd.breakdown': 'بناء الدرجة', 'fd.chain': 'سلسلة الأدلة', 'fd.entities': 'الكيانات المعنية',
    'fd.missing': 'لم تُرصد — وجودها يرفع الثقة', 'fd.benign': 'تفسيرات بريئة محتملة', 'fd.attack': 'تقنيات ATT&CK',
    'fd.cluster': 'النتيجة نفسها على {n} كيانات', 'fd.baseline': 'تطابق خط الأساس', 'fd.prior': 'الأولي', 'fd.groups': 'مجموعات الإشارات', 'fd.synergy': 'العلاقات',
    'fd.counted': 'محسوبة', 'fd.notcounted': 'غير محسوبة · المجموعة نفسها', 'fd.pick': 'اختر نتيجة لفحص سلسلة أدلتها.',
    'fd.none': 'لا توجد نتائج', 'fd.none.d': 'لا شيء تجاوز عتبة الإبلاغ، أو لم يُشغَّل تحليل بعد.',
    'fd.relations': '{n} علاقات محققة', 'fd.note': 'الدرجات ترتيب نسبي غير معيَّر وليست احتمالات.',
    'fd.formula': 'الأولي {p} + المجموعات {g} + العلاقات {s}',
    'sig.none': 'لم تنطلق إشارات', 'sig.none.d': 'شغّل تحليلاً أو امسح المرشحات لعرض إشارات SQL الخام.',
    'sig.col.id': 'الإشارة', 'sig.col.grp': 'المجموعة', 'sig.col.w': 'الوزن', 'sig.col.ent': 'الكيان', 'sig.col.sum': 'الملخص',
    'gr.3d': 'ثلاثي', 'gr.2d': 'ثنائي', 'gr.tree': 'شجرة', 'gr.rotate': 'دوران تلقائي', 'gr.fit': 'ملاءمة العرض',
    'gr.threats': 'التركيز على التهديدات', 'gr.labels': 'إظهار/إخفاء التسميات',
    'gr.proc': 'عملية', 'gr.end': 'وجهة بعيدة', 'gr.file': 'ملف على القرص', 'gr.flag': 'مُعلَّمة بنتيجة',
    'gr.parent': 'أب ← ابن', 'gr.conn': 'اتصال شبكي', 'gr.handle': 'مقبض عملية', 'gr.fileops': 'تنفيذ / وصول ملفات',
    'gr.empty': 'لا يوجد رسم بعد', 'gr.empty.d': 'شغّل تحليلاً لبناء رسم الكيانات والعمليات.',
    'gr.nodes': '{n} عقدة', 'gr.edges': '{e} رابط',
    'gr.hint': 'اسحب للتدوير · مرّر للتكبير · انقر مرتين للتركيز',
    'gr.hint2': 'اسحب للتحريك · مرّر للتكبير · انقر مرتين للتركيز',
    'gr.pid': 'PID', 'gr.path': 'مسار الصورة', 'gr.id': 'الكيان', 'gr.kind': 'النوع',
    'gr.links': 'الروابط', 'gr.findings': 'نتائج هذا الكيان', 'gr.focus': 'كيانات هذه النتيجة',
    'rel.parent': 'الأب', 'rel.child': 'الابن', 'rel.conn': 'يتصل بـ', 'rel.handle': 'مقبض إلى',
    'rel.handled': 'مقبض من', 'rel.exec': 'نُفّذ من', 'rel.read': 'يقرأ', 'rel.wrote': 'يكتب',
    'art.types': 'جداول المصنوعات', 'art.pick': 'اختر جدول مصنوعات', 'art.none': 'لا توجد صفوف مطابقة',
    'art.rows': '{n} صف', 'art.page': 'صفحة {p} من {t}', 'art.prev': 'السابق', 'art.next': 'التالي', 'art.json': 'نسخ كـ JSON',
    'cu.title': 'سلسلة الحيازة', 'cu.lede': 'كل إجراء على هذه القضية يُضاف إلى سجل مترابط بالتجزئة. تعديل أي مدخل يكسر التحقق.',
    'cu.ok': 'سلسلة التجزئة سليمة · {n} مدخلاً', 'cu.bad': 'فشل التحقق من السلسلة',
    'cu.pill.ok': 'الحيازة سليمة ({n})', 'cu.pill.bad': 'الحيازة مكسورة',
    'reg.title': 'إضافة دليل', 'reg.lede': 'سجّل ملفاً للقراءة فقط على هذا الجهاز. سيُحسب له هاش ويُدوَّن في سجل الحيازة.',
    'reg.path': 'مسار الملف', 'reg.path-ph': 'C:\\cases\\host01\\memory.raw', 'reg.kind': 'النوع', 'reg.host': 'معرّف المضيف (اختياري)',
    'an.title': 'تشغيل التحليل', 'an.lede': 'يستخرج المصنوعات ويبني الرسم ويشغّل إشارات SQL ويقيّم الفرضيات ضمن ميزانية الوقت.',
    'an.budget': 'ميزانية الوقت (ثوانٍ)', 'an.timeout': 'مهلة كل مستخرِج (ثوانٍ)',
    'ev.size': 'الحجم', 'ev.added': 'أُضيف', 'ev.hashing': 'جارٍ حساب الهاش…', 'ev.none': 'لا يوجد دليل مسجَّل',
    'ev.none.d': 'أضف صورة ذاكرة أو قرص للبدء.', 'ev.active': 'نشط',
    'msg.busy': 'التحليل جارٍ حالياً. ستظهر النتائج هنا عند اكتماله.',
    'msg.token': 'افتح رابط الوصول الذي يطبعه «dfp serve» — هذه الصفحة بلا رمز جلسة.',
    'msg.started': 'بدأ التحليل', 'msg.done': 'اكتمل التحليل · {n} نتيجة', 'msg.added': 'تم تسجيل الدليل',
    'msg.copied': 'تم النسخ إلى الحافظة', 'msg.err': 'حدث خطأ', 'msg.noev': 'أضف دليلاً أولاً',
    'run.failed': 'فشل', 'run.skipped': 'تُخطّي', 'aria.theme': 'تبديل السمة', 'aria.lang': 'تبديل اللغة',
    'cu.hash': 'هاش', 'cu.prev': 'السابق',
    'case.hint.simple': 'تقييم مبسّط بلغة واضحة لغير المختصين ومديري الحوادث.',
    'sm.run.t': 'لم يُشغَّل أي تحليل بعد', 'sm.run.d': 'شغّل التحليل وستشرح هذه الصفحة بكلمات بسيطة هل تظهر على النظام علامات هجوم.',
    'sm.run.b': 'تشغيل التحليل',
    'sm.v.high': 'تظهر على هذا النظام علامات خطيرة على وجود هجوم', 'sm.v.medium': 'يظهر على هذا النظام نشاط مشبوه',
    'sm.v.low': 'لم يُعثر إلا على ملاحظات بسيطة', 'sm.v.none': 'لم تُرصد علامات على هجوم',
    'sm.v.high.d': 'عدة دلائل مستقلة تشير إلى الاتجاه نفسه. اعتبر النظام مخترقاً محتملاً إلى أن يتحقق محقق من خلاف ذلك.',
    'sm.v.medium.d': 'حدث نشاط غير معتاد قد يشير إلى اختراق أو برنامج عادي نادر. يستحق نظرة أقرب.',
    'sm.v.low.d': 'العناصر أدناه عادةً منخفضة الخطورة أو غير ضارة. لا يلزم إجراء عاجل.',
    'sm.v.none.d': 'لم تطابق الفحوص الآلية أنماط هجوم معروفة. وهذا لا يضمن سلامة النظام.',
    'sm.incomplete': 'تنبيه: تعذّرت {n} خطوة أو انتهت مهلتها، فقد تكون النتيجة جزئية. راجع السجل للتفاصيل.',
    'sm.caveat': 'تقييم فرز آلي وليس دليلاً قاطعاً. يجب أن يؤكد محلل جنائي أي نتيجة مهمة.',
    'sm.counts': '{s} خطيرة · {m} تستحق الفحص · {l} بسيطة',
    'sm.scope': 'جرى فحص {p} عملية و{e} وجهة خارجية.',
    'sm.found': 'ما الذي وُجد', 'sm.means': 'ماذا يعني ذلك', 'sm.todo': 'الإجراء الموصى به',
    'sm.who': 'البرامج المعنية', 'sm.why': 'الدلائل التقنية المرصودة', 'sm.harmless': 'قد يكون غير ضار إذا',
    'sm.tech': 'فحص النتيجة', 'sm.times': '{n} تنبيهات متصلة', 'sm.now': 'الخطوات الفورية التالية', 'sm.gloss': 'قاموس المصطلحات الجنائية',
    'sm.lvl.high': 'خطير', 'sm.lvl.medium': 'يستحق الفحص', 'sm.lvl.low': 'بسيط',
    'sm.conf.high': 'مؤشرات قوية', 'sm.conf.medium': 'مؤشرات متوسطة', 'sm.conf.low': 'مؤشرات ضعيفة',
    'sm.now.high.1': 'اعزل الجهاز عن الشبكة مع إبقائه مشغّلاً للحفاظ على أدلة الذاكرة المتطايرة.',
    'sm.now.high.2': 'صعّد الحادثة إلى فريق الأمن أو المستجيب للحوادث وصدّر التقرير التقني.',
    'sm.now.high.3': 'لا تسجّل الدخول إلى حسابات حساسة من هذا الجهاز؛ غيّر كلمات المرور من جهاز نظيف.',
    'sm.now.medium.1': 'اطلب من محلل جنائي فحص العناصر المصنفة «يستحق الفحص».',
    'sm.now.medium.2': 'حافظ على حالة الأدلة كما هي حتى يكتمل التحقيق.',
    'sm.now.low.1': 'لا حاجة لاحتواء عاجل. راجع هذه الملاحظات ضمن الفرز المعتاد.',
    'sm.now.none.1': 'لم تنطلق تنبيهات آلية. إن بقيت الشكوك فافحص المصنوعات الخام يدوياً.',
    'g.process': ['العملية (Process)', 'برنامج يعمل حالياً في الذاكرة.'],
    'g.memory': ['صورة الذاكرة', 'لقطة لحظية للذاكرة المتطايرة حيث توجد البرمجيات عديمة الملفات وحالة الشبكة الحية.'],
    'g.malware': ['البرمجية الخبيثة', 'برنامج صُمّم للإضرار أو التجسس أو السيطرة غير المصرح بها على النظام.'],
    'g.c2': ['القيادة والتحكم (C2)', 'خادم خارجي يتحكم به المهاجم لإصدار الأوامر أو استقبال البيانات المسروقة.'],
    'g.inject': ['حقن الشيفرة', 'إدخال شيفرة تنفيذية مخفية داخل ذاكرة عملية شرعية.'],
    'g.persist': ['الاستمرارية', 'آليات يستخدمها المهاجمون ليبقى البرنامج الخبيث يعمل بعد إعادة التشغيل.'],
    'ex.export': 'تصدير CSV', 'ex.what': 'ما هذا', 'ex.look': 'ما الذي تبحث عنه',
    'ex.related': 'العملية نفسها في جداول أخرى', 'ex.pivot': 'تصفية بهذه القيمة',
    'ex.capped': 'أول {n} صف فقط', 'ex.openGraph': 'فتح في الرسم',
    'ex.labels.friendly': 'أسماء مبسّطة', 'ex.labels.raw': 'الأسماء الأصلية', 'ex.columns': 'الأعمدة',
    'ex.filter': 'تصفية', 'ex.sortasc': 'فرز تصاعدي', 'ex.sortdesc': 'فرز تنازلي', 'ex.apply': 'تطبيق', 'ex.clearall': 'مسح الكل',
    'ex.top': 'القيم الأكثر تكراراً', 'ex.contains': 'يحتوي', 'ex.eq': 'يساوي', 'ex.ne': 'لا يساوي',
    'ex.gt': 'أكبر من', 'ex.lt': 'أصغر من', 'ex.empty': 'فارغ', 'ex.notempty': 'غير فارغ', 'ex.value': 'القيمة',
    'ex.from': 'أنتجه', 'ex.exported': 'تم تصدير {n} صف', 'msg.net': 'تعذّر الوصول إلى خادم DFP. هل ما زال «dfp serve» يعمل؟',
    'story.inc': 'الحوادث المترابطة', 'story.time': 'الخط الزمني الموحّد',
    'story.hint.inc': 'نتائج وإشارات ضعيفة وعلاقات كيانات مجمّعة في قصص هجوم متعددة المراحل.',
    'story.hint.time': 'كل ختم زمني مستعاد من مصنوعات الذاكرة والقرص مرتّباً زمنياً بتوقيت UTC.',
    'ph.search-tl': 'ابحث في أحداث الخط الزمني أو التفاصيل…',
    'tl.start-ph': 'البداية UTC', 'tl.end-ph': 'النهاية UTC',
    'st.none': 'لا توجد حوادث مترابطة', 'st.none.d': 'لم تُربط عمليات متعددة الخطوات. النتائج الفردية تظهر تحت النتائج.',
    'st.title': 'اقتحام متعدد المراحل: {s}', 'st.stages': 'مراحل ATT&CK المغطاة', 'st.what': 'التسلسل الزمني للقصة', 'st.parts': 'مكونات الدرجة',
    'st.sum': '{p} عملية · {f} نتيجة · {s} إشارة · {x} نمط عبر الإشارات', 'st.noparts': 'لا شيء',
    'st.p.findings': 'أقوى النتائج', 'st.p.evidence': 'الأدلة المستقلة', 'st.p.breadth': 'اتساع المراحل', 'st.p.spread': 'انتشار العمليات',
    'st.started': 'بدأت', 'st.seen': 'رُصد', 'st.pattern': 'نمط عبر الإشارات', 'st.entities': 'المشاركون', 'st.findings': 'النتائج المرتبطة', 'st.time.none': 'بلا ختم زمني',
    'st.span': 'يمتد {a} ← {b}', 'st.explain': 'تُربط الأحداث عبر شجرة العمليات أو الوجهات الخارجية المشتركة أو مقابض العمليات.',
    'tl.all': 'كل الأنواع', 'tl.flagged': 'الكيانات المعلّمة فقط', 'tl.rows': '{n} حدث', 'tl.none': 'لا توجد أختام زمنية تطابق المرشحات.',
    'tl.process_start': 'بدء عملية', 'tl.program_run': 'تشغيل برنامج', 'tl.file_seen': 'ملف Shimcache', 'tl.module_timestamp': 'زمن وحدة',
    'sm.story': 'قصص الهجوم', 'sm.story.d': 'رُبطت دلائل منفصلة كثيرة في عملية واحدة.', 'sm.story.open': 'عرض قصة الهجوم',
    'ta.initial-access': 'الوصول الأولي', 'ta.execution': 'التنفيذ', 'ta.persistence': 'الاستمرارية', 'ta.privilege-escalation': 'رفع الصلاحيات',
    'ta.defense-evasion': 'تفادي الدفاعات', 'ta.credential-access': 'سرقة بيانات الدخول', 'ta.discovery': 'الاستكشاف', 'ta.lateral-movement': 'التحرك الجانبي',
    'ta.collection': 'الجمع', 'ta.command-and-control': 'القيادة والتحكم', 'ta.exfiltration': 'تسريب البيانات', 'ta.impact': 'التأثير',
  },
};

/* Plain-language attack category mapping */
const CATS = [
  ['ransom', /ransom/], ['exfil', /exfil|collection/], ['cred', /credential|lsass|harvest/], ['priv', /privilege/], ['inject', /inject/],
  ['hollow', /hollow|ghost|doppel/], ['persist', /persist/], ['lateral', /lateral|wmi/], ['remote', /remote_/], ['phish', /phish|document_app|double_ext|lure/],
  ['evade', /defense|masquerad|typosquat|lineage|duplicate|disguised|svchost/], ['hidden', /hidden|rootkit/], ['fileless', /fileless|lolbin/],
  ['discover', /discovery/], ['full', /full|apt|suspicious_process/],
];
const CAT_TEXT = {
  en: {
    ransom: ['Signs of ransomware', 'A program looks like it is locking or encrypting files and may be trying to stop recovery.', 'Disconnect the computer now, keep it powered on, and contact your security team.'],
    exfil: ['Data may be leaving the computer', 'Files were staged or gathered and sent to an external network address.', 'Identify sensitive data on this host and alert your security team.'],
    cred: ['Possible password or credential theft', 'A program accessed sensitive Windows credential stores in a way normal software rarely does.', 'Treat passwords used on this host as exposed and rotate them from a clean device.'],
    priv: ['Privilege escalation attempt', 'A program appears to be borrowing rights of a higher-privilege account.', 'Have an investigator review the accounts and tokens used on this computer.'],
    inject: ['Hidden code inside a normal program', 'Unknown code was placed inside a legitimate program’s memory, often paired with external network traffic.', 'Do not trust the listed programs; ask an investigator to inspect and remediate.'],
    hollow: ['A program that is not what it claims', 'A running program’s in-memory image no longer matches its file on disk.', 'Have an investigator examine the listed processes before reusing the system.'],
    persist: ['Automatic startup persistence configured', 'A program or task was configured to survive reboots and launch automatically.', 'Verify whether it was authorized; have unknown entries removed by an investigator.'],
    lateral: ['Possible spread to other computers', 'Remote-management or administrative share features were used to reach other hosts.', 'Check contacted hosts and notify your security team immediately.'],
    remote: ['Remote access activity', 'Remote administration or tunneling software appears active.', 'Confirm with IT whether this tool is authorized; isolate if unexpected.'],
    phish: ['Suspicious document or lure behavior', 'A document application spawned a command shell or a file disguised its extension.', 'Trace the email or download source and warn affected recipients.'],
    evade: ['Program masquerading as a system component', 'A process uses a trusted Windows name from an unexpected path or parent.', 'Confirm with IT whether this binary is expected; otherwise investigate closely.'],
    hidden: ['Program attempting to stay hidden', 'A process or driver appears in low-level scans but is missing from standard OS lists.', 'Request deep forensic inspection; hidden processes are high-risk.'],
    fileless: ['Fileless script or LOLBin execution', 'Built-in Windows tools such as PowerShell were invoked in an obfuscated or suspicious manner.', 'Ask an investigator to review the full command lines.'],
    discover: ['Network or system reconnaissance', 'Commands were executed to map local accounts, shares, or network topology.', 'Verify whether this was authorized admin activity.'],
    full: ['Multi-stage intrusion chain', 'Multiple independent clues line up across execution, evasion, persistence, and network contact.', 'Treat as a likely incident: isolate the host, leave power on, and escalate immediately.'],
    other: ['Unusual forensic behavior', 'Automated checks detected activity matching a known attacker technique.', 'Ask an investigator to review the technical details.'],
  },
  ar: {
    ransom: ['علامات على برنامج فدية', 'يبدو أن برنامجاً يقفل الملفات أو يشفّرها وقد يحاول منع الاسترداد.', 'اعزل الجهاز عن الشبكة الآن وأبقه شغّالاً واتصل بفريق الأمن.'],
    exfil: ['احتمال تسريب بيانات من الجهاز', 'جُمعت ملفات وأُرسلت عبر برنامج إلى عنوان شبكي خارجي.', 'حدّد البيانات الحساسة على هذا الجهاز وأبلغ فريق الأمن فوراً.'],
    cred: ['احتمال سرقة كلمات المرور', 'حاول برنامج قراءة مخازن بيانات الدخول الحساسة في ويندوز بطريقة غير معتادة.', 'اعتبر كلمات المرور مكشوفة وغيّرها من جهاز آخر نظيف.'],
    priv: ['محاولة رفع الصلاحيات', 'يبدو أن برنامجاً يستعير صلاحيات حساب أعلى للسيطرة على النظام.', 'اطلب من محقق مراجعة الحسابات والصلاحيات المستخدمة.'],
    inject: ['شيفرة مخفية داخل برنامج عادي', 'وُضعت شيفرة مجهولة داخل ذاكرة برنامج سليم، غالباً مع اتصال خارجي.', 'لا تثق بالبرامج المذكورة واطلب من محقق فحصها وإزالتها.'],
    hollow: ['برنامج يخفي هويته الحقيقية', 'لم تعد صورة البرنامج في الذاكرة تطابق الملف الموجود على القرص.', 'اطلب من محقق فحص العمليات المذكورة قبل إعادة استخدام الجهاز.'],
    persist: ['إعداد استمرارية بعد إعادة التشغيل', 'ضُبط برنامج أو مهمة ليعمل تلقائياً عند كل إقلاع.', 'تحقق من مشروعيته، واطلب من محقق إزالة غير المعروف منه.'],
    lateral: ['احتمال الانتشار إلى أجهزة أخرى', 'استُخدمت ميزات الإدارة عن بُعد للوصول إلى أجهزة أخرى في الشبكة.', 'افحص الأجهزة التي تم الاتصال بها وحذّر فريق الأمن.'],
    remote: ['نشاط وصول عن بُعد', 'تبدو أداة تحكم عن بُعد نشطة على الجهاز.', 'تأكد من قسم تقنية المعلومات هل هي مصرح بها، وإلا فاعزل الجهاز.'],
    phish: ['سلوك مريب لمستند أو طعم تصيّد', 'شغّل برنامج مستندات أداة أوامر أو تنكّر ملف بامتداد مزدوج.', 'تتبّع البريد أو التنزيل المصدر وحذّر المستلمين.'],
    evade: ['برنامج يتنكر كمكوّن نظام', 'تستخدم عملية اسماً موثوقاً من ويندوز لكن من مسار أو أب غير صحيح.', 'تأكد مع تقنية المعلومات أو افحص الملف التنفيذي.'],
    hidden: ['برنامج يحاول الاختفاء', 'يظهر برنامج في الفحوص العميقة ويغيب عن قوائم النظام المعتادة.', 'اطلب فحصاً جنائياً عميقاً؛ العمليات المخفية عالية الخطورة.'],
    fileless: ['تنفيذ عديم الملفات عبر أدوات النظام', 'استُخدمت أدوات مثل PowerShell بطريقة مموّهة أو مريبة.', 'اطلب من محقق مراجعة سطور الأوامر الكاملة.'],
    discover: ['استكشاف للنظام أو الشبكة', 'نُفّذت أوامر لرسم خريطة الحسابات أو الشبكة.', 'تحقق هل كان ذلك عملاً إدارياً مصرحاً به.'],
    full: ['سلسلة اقتحام متعددة المراحل', 'دلائل مستقلة متسقة عبر التنفيذ والتمويه والاستمرارية والاتصال الخارجي.', 'تعامل معه كحادث حقيقي: اعزل الجهاز وأبقه شغّالاً وصعّد فوراً.'],
    other: ['سلوك جنائي غير معتاد', 'رصدت الفحوص الآلية نشاطاً يطابق أسلوب مهاجم معروف.', 'اطلب من محقق مراجعة التفاصيل التقنية.'],
  },
};
const catOf = (hid) => { const id = String(hid || '').toLowerCase(); for (const [k, re] of CATS) if (re.test(id)) return k; return 'other'; };

/* Artifact investigator hints (memory + disk) */
const ART_HINT = {
  en: {
    process: ['Every process found in memory, with parent, path, command line and start time.', 'Wrong parent for a system process, odd paths (Users, Temp, Public), encoded command lines.'],
    connection: ['Network connections and listening ports owned by processes.', 'Unexpected outbound IPs, non-standard ports, processes that should not network.'],
    handle: ['Open handles held by processes (files, keys, processes).', 'High-access handles targeting lsass.exe or unrelated processes.'],
    memory_region: ['Virtual memory regions with protection flags.', 'Private regions marked EXECUTE + WRITE (RWX).'],
    scan_hit: ['YARA pattern matches across memory or files.', 'Which rule matched and in which process or offset.'],
    malfind_hit: ['Regions flagged as possible injected code.', 'Executable private memory starting with MZ headers or shellcode.'],
    hollow_process: ['Processes whose in-memory PE image diverges from disk.', 'Different image base or headers from the claimed path.'],
    suspicious_thread: ['Threads starting outside mapped modules.', 'Start addresses in private memory inside system processes.'],
    process_visibility: ['Cross-view process presence across pslist, psscan, csrss, threads.', 'Processes visible in psscan/threads but missing from pslist.'],
    ghost_process: ['Processes whose backing file was deleted or modified.', 'Running programs with missing disk backing files.'],
    registry_key: ['Registry keys recovered from memory hives.', 'Run/RunOnce, Services, and IFEO entries pointing to writable paths.'],
    scheduled_task: ['Scheduled tasks recovered from memory.', 'Tasks launching scripts or binaries from Temp/AppData.'],
    service: ['Windows services with binary paths and ServiceDlls.', 'Unquoted paths, ServiceDll outside System32, user-writable folders.'],
    loaded_module: ['DLLs loaded into each process.', 'System processes loading DLLs from Temp/Users/Downloads.'],
    kernel_driver: ['Loaded kernel drivers.', 'Unsigned or recently dropped drivers in odd paths.'],
    ssdt_hook: ['System call table entries pointing outside ntoskrnl.', 'Any non-kernel target indicates rootkit hooking.'],
    system_callback: ['Kernel callbacks registered by drivers.', 'Callbacks pointing to unknown or hidden drivers.'],
    kernel_module: ['Kernel modules from module lists and scans.', 'Modules missing from PsLoadedModuleList or in odd paths.'],
    userassist: ['GUI programs launched by the user, with run counts and times.', 'Execution of tools matching the incident window.'],
    shimcache: ['Application compatibility cache of executables seen on the system.', 'Binaries executed from temporary or staging paths.'],
    envars: ['Environment variables per process.', 'Modified PATH, suspicious TEMP directories, injected vars.'],
    process_privileges: ['Token privileges held by each process.', 'SeDebugPrivilege or SeImpersonatePrivilege enabled abnormally.'],
    kernel_timer: ['Kernel timers and DPC callbacks.', 'Timers pointing outside signed kernel modules.'],
    console_history: ['Console command history recovered from conhost memory.', 'Reconnaissance, credential access, or lateral movement commands.'],
    file_record: ['Filesystem MFT/FAT entries including deleted files and ADS.', 'Deleted executables, files in Temp/Public, timestomped timestamps.'],
    usn_record: ['NTFS USN change journal records.', 'Mass file renames/deletes (ransomware) or tool deletion after execution.'],
    event_record: ['Windows Event Log (EVTX) records.', 'Logon events (4624/4625), service installs (7045), log clearing (1102/104).'],
    registry_value: ['Decoded Windows registry values (Run keys, BAM, policies, services).', 'Persistence keys, disabled Defender/firewall, RDP/WDigest settings.'],
    prefetch_entry: ['Windows Prefetch execution artifacts with run counts and timestamps.', 'Staging tools executed and later deleted from disk.'],
    amcache_entry: ['Amcache inventory records with SHA-1 hashes and first-seen times.', 'Uncommon binaries executed on the host even after cleanup.'],
    shellbag_entry: ['Explorer Shellbags tracking accessed folders and archives.', 'Interactive browsing of sensitive shares, archives, or USB drives.'],
    browser_history: ['Chromium/Firefox browsing history, downloads, and search terms.', 'Downloaded payloads, phishing URLs, or C2 staging portals.'],
    srum_entry: ['System Resource Usage Monitor (SRUM) network and app metrics.', 'Unexpected processes transmitting large byte volumes externally.'],
    carve_hit: ['Files carved from unallocated disk clusters.', 'Deleted payloads, scripts, or documents recovered from free space.'],
    file_data_hash: ['Cryptographic file hashes and Known-File Filtering (KFF) verdicts.', 'Known-bad hashes or unverifiable/unsigned executables.'],
    bitlocker_state: ['BitLocker volume encryption and key-protector state.', 'Locked volumes or protector metadata.'],
    vss_snapshot: ['Volume Shadow Copy snapshots and live-vs-historical diffs.', 'Files or logs deleted on live disk that survive in snapshots.'],
    command_history: ['PSReadLine, PowerShell transcripts, and shell command histories.', 'Encoded PowerShell, credential dumping, or lateral movement commands.'],
    wmi_subscription: ['WMI permanent event filters, consumers, and bindings.', 'Fileless persistence via CommandLineEventConsumer or ActiveScript.'],
    sam_account: ['Local SAM user accounts and F-value metadata.', 'Newly created or hidden local administrator accounts.'],
    bits_job: ['Background Intelligent Transfer Service (BITS) jobs.', 'Stealthy payload downloads or persistence notifications.'],
    timeline_event: ['Unified disk timeline events synthesized across all disk extractors.', 'Clusters of download -> execution -> deletion activity.'],
  },
  ar: {
    process: ['كل عملية في الذاكرة مع الأب والمسار وسطر الأوامر ووقت البدء.', 'أب غير صحيح لعملية نظام، مسارات Temp/Users، أوامر مشفرة.'],
    connection: ['الاتصالات الشبكية والمنافذ المفتوحة لكل عملية.', 'عناوين خارجية غير متوقعة أو منافذ غير معتادة.'],
    handle: ['المقابض المفتوحة لدى العمليات (ملفات، مفاتيح، عمليات).', 'مقابض بصلاحيات عالية نحو lsass.exe أو عمليات أخرى.'],
    memory_region: ['مناطق الذاكرة الافتراضية وأعلام الحماية.', 'مناطق خاصة قابلة للتنفيذ والكتابة معاً (RWX).'],
    scan_hit: ['مطابقات قواعد YARA عبر الذاكرة أو الملفات.', 'القاعدة المطابقة والعملية والإزاحة.'],
    malfind_hit: ['مناطق يشتبه باحتوائها على شيفرة محقونة.', 'ذاكرة خاصة قابلة للتنفيذ تبدأ برأس MZ أو شيفرة صدفية.'],
    hollow_process: ['عمليات تختلف صورتها في الذاكرة عن الملف على القرص.', 'تباين قاعدة الصورة أو الترويسة عن المسار المعلن.'],
    suspicious_thread: ['خيوط تبدأ خارج الوحدات المحمّلة المعروفة.', 'عناوين بداية في ذاكرة خاصة داخل عمليات نظام.'],
    process_visibility: ['مقارنة ظهور العمليات عبر pslist وpsscan وcsrss.', 'عمليات ظاهرة في psscan وغائبة عن pslist.'],
    ghost_process: ['عمليات حُذف ملفها الداعم على القرص.', 'برامج تعمل دون ملف تنفيذي خلفها.'],
    registry_key: ['مفاتيح السجل المستعادة من الذاكرة.', 'مداخل Run/Services/IFEO تشير إلى مسارات قابلة للكتابة.'],
    scheduled_task: ['المهام المجدولة المستعادة من الذاكرة.', 'مهام تشغّل سكربتات من مجلدات Temp أو AppData.'],
    service: ['خدمات ويندوز ومساراتها ومكتبات ServiceDll.', 'مسارات غير مقتبسة أو مكتبات خارج System32.'],
    loaded_module: ['مكتبات DLL المحمّلة داخل كل عملية.', 'عمليات نظام تحمّل مكتبات من Temp أو Downloads.'],
    kernel_driver: ['مشغّلات النواة المحمّلة.', 'مشغّلات غير موقعة أو مضافة حديثاً من مسارات غريبة.'],
    ssdt_hook: ['مداخل جدول استدعاءات النظام المشيرة خارج النواة.', 'أي تحويل يشير إلى جذور خفية (Rootkit).'],
    system_callback: ['ردود نداء النواة المسجّلة.', 'ردود نداء تعود لمشغّلات مجهولة.'],
    kernel_module: ['وحدات النواة من القوائم والمسح.', 'وحدات غائبة عن القائمة الرسمية أو بمسارات غريبة.'],
    userassist: ['البرامج المشغّلة عبر الواجهة الرسومية مع عدد المرات.', 'تشغيل أدوات يطابق نافذة الحادثة.'],
    shimcache: ['ذاكرة التوافق للبرامج التي وُجدت على النظام.', 'ملفات نُفّذت من مسارات مؤقتة.'],
    envars: ['متغيرات البيئة لكل عملية.', 'تعديل PATH أو متغيرات محقونة.'],
    process_privileges: ['امتيازات كل عملية.', 'تفعيل SeDebugPrivilege أو SeImpersonatePrivilege بشكل غير معتاد.'],
    kernel_timer: ['مؤقتات النواة وردود ندائها.', 'مؤقتات تشير خارج الوحدات الموقّعة.'],
    console_history: ['سجل أوامر موجه الأوامر من الذاكرة.', 'أوامر استكشاف أو سرقة بيانات دخول.'],
    file_record: ['سجلات ملفات NTFS/FAT شاملة المحذوفة.', 'ملفات تنفيذية محذوفة أو في Temp أو متلاعب بأختامها الزمنية.'],
    usn_record: ['سجل تغييرات NTFS USN.', 'حذف أو إعادة تسمية جماعية أو حذف أداة بعد تشغيلها.'],
    event_record: ['سجلات أحداث ويندوز (EVTX).', 'تسجيلات الدخول 4624/4625، تثبيت خدمات 7045، مسح السجل 1102.'],
    registry_value: ['قيم السجل المفكوكة (Run, BAM, السياسات).', 'آليات الاستمرارية أو تعطيل الحماية.'],
    prefetch_entry: ['ملفات Prefetch لتشغيل البرامج.', 'أدوات نُفّذت ثم حُذفت لاحقاً من القرص.'],
    amcache_entry: ['سجل Amcache مع بصمات SHA-1.', 'ملفات تنفيذية نادرة شُغّلت حتى بعد حذفها.'],
    shellbag_entry: ['سجل تصفح المجلدات Shellbags.', 'وصول تفاعلي لمجلدات حساسة أو وسائط خارجية.'],
    browser_history: ['سجل المتصفح والتنزيلات والبحث.', 'تنزيل حمولات أو روابط تصيّد أو خوادم تحكم.'],
    srum_entry: ['إحصاءات استهلاك الشبكة والتطبيقات SRUM.', 'عمليات ترسل أحجام بيانات كبيرة للخارج.'],
    carve_hit: ['ملفات مستخرجة من المساحة غير المخصصة.', 'حمولات أو سكربتات محذوفة مستعادة.'],
    file_data_hash: ['بصمات الملفات وتصنيف KFF.', 'بصمات معروفة الخباثة أو ملفات غير موقعة.'],
    bitlocker_state: ['حالة تشفير BitLocker وحماة المفاتيح.', 'أقسام مقفلة أو معلومات الحماية.'],
    vss_snapshot: ['لقطات النسخ الاحتياطية VSS والفروق مع القرص الحي.', 'ملفات أو سجلات محذوفة ما زالت في اللقطات.'],
    command_history: ['سجل أوامر PowerShell والصدفة.', 'أوامر PowerShell مشفرة أو سرقة بيانات دخول.'],
    wmi_subscription: ['اشتراكات WMI الدائمة.', 'استمرارية عديمة الملفات عبر WMI.'],
    sam_account: ['حسابات المستخدمين المحلية SAM.', 'حسابات مسؤولين محلية مضافة حديثاً.'],
    bits_job: ['مهام النقل بالخلفية BITS.', 'تنزيل حمولات خفي.'],
    timeline_event: ['أحداث الخط الزمني الموحد للقرص.', 'تتابع التنزيل ثم التنفيذ ثم الحذف.'],
  },
};

/* Friendly column labels: [en, ar, help en, help ar] */
const COLS = {
  pid: ['Process ID', 'معرّف العملية', 'Numeric Windows process identifier.', 'المعرّف الرقمي للعملية في ويندوز.'],
  ppid: ['Parent PID', 'معرّف الأب', 'PID of the process that spawned this one.', 'معرّف العملية التي أنشأت هذه العملية.'],
  owner_pid: ['Owner PID', 'معرّف المالك', 'PID of the process owning this row.', 'معرّف العملية المالكة لهذا الصف.'],
  target_pid: ['Target PID', 'معرّف الهدف', 'PID of the target process.', 'معرّف العملية الهدف.'],
  tid: ['Thread ID', 'معرّف الخيط', 'Thread identifier inside the process.', 'معرّف الخيط داخل العملية.'],
  name: ['Name', 'الاسم', 'File or object name.', 'اسم الملف أو الكائن.'],
  process_name: ['Process', 'العملية', 'Process executable name.', 'اسم ملف العملية.'],
  image_path: ['Image path', 'مسار الملف', 'Full path of the executable.', 'المسار الكامل للملف التنفيذي.'],
  cmdline: ['Command line', 'سطر الأوامر', 'Command-line arguments passed at launch.', 'معاملات التشغيل الممررة عند البدء.'],
  create_time: ['Created (UTC)', 'وقت الإنشاء (UTC)', 'Timestamp when created.', 'الختم الزمني للإنشاء.'],
  eprocess_addr: ['Kernel address', 'عنوان النواة', 'Virtual address of EPROCESS structure.', 'العنوان الافتراضي لبنية EPROCESS.'],
  source_ref: ['Source ref', 'مرجع المصدر', 'Offset/address inside the evidence.', 'الموضع داخل الدليل.'],
  extractor_id: ['Extractor', 'المستخرِج', 'Plugin that extracted this row.', 'الأداة التي استخرجت الصف.'],
  entity_id: ['Entity ID', 'معرّف الكيان', 'Canonical entity link ID.', 'معرّف ربط الكيان.'],
  owner_entity_id: ['Owner entity', 'كيان المالك', 'Canonical entity ID of owner.', 'المعرّف الداخلي للمالك.'],
  protocol: ['Protocol', 'البروتوكول', 'Transport protocol (TCP/UDP).', 'بروتوكول الشبكة.'],
  local_addr: ['Local IP', 'العنوان المحلي', 'Local socket IP address.', 'عنوان IP المحلي.'],
  local_port: ['Local port', 'المنفذ المحلي', 'Local socket port.', 'المنفذ المحلي.'],
  remote_addr: ['Remote IP', 'العنوان البعيد', 'Remote peer IP address.', 'عنوان الطرف البعيد.'],
  remote_port: ['Remote port', 'المنفذ البعيد', 'Remote peer port.', 'منفذ الطرف البعيد.'],
  state: ['State', 'الحالة', 'Connection or object state.', 'حالة الاتصال أو الكائن.'],
  handle_type: ['Handle type', 'نوع المقبض', 'Object type held open.', 'نوع الكائن المفتوح.'],
  target_name: ['Target', 'الهدف', 'Name of opened object.', 'اسم الكائن المفتوح.'],
  granted_access: ['Access mask', 'صلاحيات الوصول', 'Granted access rights bitmask.', 'قناع بتّات الصلاحية الممنوحة.'],
  start_addr: ['Start addr', 'عنوان البداية', 'Memory region start address.', 'بداية منطقة الذاكرة.'],
  end_addr: ['End addr', 'عنوان النهاية', 'Memory region end address.', 'نهاية منطقة الذاكرة.'],
  protection: ['Protection', 'الحماية', 'Page protection flags (e.g. RWX).', 'أعلام حماية الصفحات.'],
  is_private: ['Private', 'خاصة', 'True if private (unbacked) memory.', 'ذاكرة خاصة غير مربوطة بملف.'],
  mapped_file: ['Mapped file', 'الملف المربوط', 'Backing file mapped into memory.', 'الملف المربوط بالمنطقة.'],
  rule: ['Rule', 'القاعدة', 'Matching YARA or detection rule.', 'اسم القاعدة المطابقة.'],
  offset: ['Offset', 'الإزاحة', 'Byte offset in image or region.', 'الإزاحة بالبايت.'],
  path: ['Path', 'المسار', 'File or registry path.', 'مسار الملف أو السجل.'],
  size: ['Size', 'الحجم', 'Size in bytes.', 'الحجم بالبايت.'],
  is_deleted: ['Deleted', 'محذوف', 'Whether the record was deleted.', 'هل السجل محذوف.'],
  sha256: ['SHA-256', 'SHA-256', 'Cryptographic SHA-256 digest.', 'البصمة التشفيرية SHA-256.'],
  kff_status: ['KFF verdict', 'حكم KFF', 'Known-file filtering verdict.', 'تصنيف قاعدة البصمات المعروفة.'],
  event_id: ['Event ID', 'رقم الحدث', 'Windows Event Log ID.', 'معرّف حدث ويندوز.'],
  channel: ['Channel', 'القناة', 'EVTX log channel.', 'قناة سجل الأحداث.'],
  timestamp: ['Timestamp (UTC)', 'الختم الزمني (UTC)', 'Event timestamp in UTC.', 'الوقت بتوقيت UTC.'],
  reason_names: ['USN reason', 'سبب USN', 'NTFS journal reason flags.', 'أعلام سبب التغيير في USN.'],
  key_path: ['Registry key', 'مفتاح السجل', 'Registry key path.', 'مسار مفتاح السجل.'],
  value_name: ['Value name', 'اسم القيمة', 'Registry value name.', 'اسم القيمة في السجل.'],
  value_data: ['Value data', 'بيانات القيمة', 'Decoded value content.', 'محتوى القيمة المفكوك.'],
  app_name: ['Program', 'البرنامج', 'Application name.', 'اسم البرنامج.'],
  run_count: ['Runs', 'مرات التشغيل', 'Execution count.', 'عدد مرات التشغيل.'],
  last_run_time: ['Last run (UTC)', 'آخر تشغيل (UTC)', 'Most recent execution time.', 'آخر وقت تشغيل.'],
  last_modified: ['Modified (UTC)', 'آخر تعديل (UTC)', 'Last modification timestamp.', 'وقت آخر تعديل.'],
  url: ['URL', 'الرابط', 'Visited or downloaded URL.', 'الرابط المزار أو المنزّل.'],
  bytes_sent: ['Bytes sent', 'بايت مرسلة', 'Bytes transmitted externally.', 'البايت المرسلة.'],
  bytes_received: ['Bytes recv', 'بايت مستقبلة', 'Bytes received.', 'البايت المستقبلة.'],
  service_name: ['Service', 'الخدمة', 'Windows service name.', 'اسم الخدمة.'],
  binary_path: ['Binary path', 'مسار التنفيذي', 'Service executable command.', 'أمر تشغيل الخدمة.'],
  module_name: ['Module', 'الوحدة', 'DLL or driver module name.', 'اسم الوحدة.'],
  is_hooked: ['Hooked', 'معلَّق', 'Whether hooked outside kernel.', 'هل توجد إعادة توجيه.'],
};

const TACTICS = [
  'initial-access', 'execution', 'persistence', 'privilege-escalation',
  'defense-evasion', 'credential-access', 'discovery', 'lateral-movement',
  'collection', 'command-and-control', 'exfiltration', 'impact',
];
const PID_KEYS = new Set(['pid', 'ppid', 'owner_pid', 'target_pid', 'tid']);
const DEFAULT_HIDDEN = ['entity_id', 'owner_entity_id', 'extractor_id'];
const EXPORT_CAP = 5000;
const OP_KEYS = { contains: 'ex.contains', eq: 'ex.eq', ne: 'ex.ne', gt: 'ex.gt', lt: 'ex.lt', empty: 'ex.empty', notempty: 'ex.notempty' };

/* ═══════════════ Toolkit ═══════════════ */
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
  case: [['path', 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z'], ['path', 'M14 2v6h6'], ['line', 8, 13, 16, 13], ['line', 8, 17, 13, 17]],
  story: [['line', 4, 6, 20, 6], ['line', 4, 12, 14, 12], ['line', 4, 18, 18, 18], ['circle', 18, 12, 2]],
  findings: [['path', 'M12 3l7.5 3v5.2c0 4.7-3.2 8.2-7.5 9.8-4.3-1.6-7.5-5.1-7.5-9.8V6L12 3z'], ['line', 12, 8.5, 12, 12.5], ['line', 12, 15.6, 12, 15.7]],
  graph: [['circle', 6, 6.5, 2.6], ['circle', 18, 8, 2.6], ['circle', 10.5, 18, 2.6], ['line', 8.5, 6.8, 15.4, 7.7], ['line', 7.2, 8.8, 9.4, 15.6], ['line', 16.8, 10.3, 12.2, 16]],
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
  tag: [['path', 'M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z'], ['circle', 7, 7, 1.5]],
  verified: [['path', 'M12 3l7.5 3v5.2c0 4.7-3.2 8.2-7.5 9.8-4.3-1.6-7.5-5.1-7.5-9.8V6L12 3z'], ['path', 'M8.5 12l2.5 2.5 4.5-5']],
  alert: [['path', 'M12 4l9 16H3L12 4z'], ['line', 12, 10, 12, 14], ['line', 12, 17, 12, 17.1]],
  external: [['path', 'M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5']],
  sidebar: [['rect', 3, 4, 18, 16, 2], ['line', 9, 4, 9, 20]],
  cmd: [['path', 'M18 3a3 3 0 0 0-3 3v12a3 3 0 0 0 3 3 3 3 0 0 0 3-3 3 3 0 0 0-3-3H6a3 3 0 0 0-3 3 3 3 0 0 0 3 3 3 3 0 0 0 3-3V6a3 3 0 0 0-3-3 3 3 0 0 0-3 3 3 3 0 0 0 3 3h12a3 3 0 0 0 3-3 3 3 0 0 0-3-3z']],
};
const SVGNS = 'http://www.w3.org/2000/svg';
function icon(name) {
  const svg = document.createElementNS(SVGNS, 'svg');
  for (const [k, v] of Object.entries({ viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.75', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' })) svg.setAttribute(k, v);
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
  mk('circle', { cx: 20, cy: 20, r: 16, 'stroke-width': 1.7, opacity: 0.45 });
  mk('line', { x1: 12, y1: 24, x2: 20, y2: 12, 'stroke-width': 1.8 });
  mk('line', { x1: 20, y1: 12, x2: 29, y2: 25, 'stroke-width': 1.8 });
  mk('line', { x1: 12, y1: 24, x2: 29, y2: 25, 'stroke-width': 1.6, opacity: 0.5 });
  for (const [cx, cy, r] of [[12, 24, 3.2], [20, 12, 3.8], [29, 25, 3.2]]) mk('circle', { cx, cy, r, fill: 'currentColor', stroke: 'none' });
  svg.setAttribute('class', 'brand-svg');
  return svg;
}

/* ═══════════════ State ═══════════════ */
const S = {
  lang: store('dfp.lang') || 'en',
  theme: store('dfp.theme') || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'),
  collapsed: store('dfp.collapsed') === '1',
  view: 'overview',
  meta: null,
  evs: [],
  ev: null,
  job: { status: 'idle', progress: [] },
  cache: new Map(),
  sev: 'all', fq: '', fsel: null,
  findTab: 'hyps', sigQ: '', sigGrp: '',
  story: { tab: 'inc', sel: null, tl: { q: '', start: '', end: '', kind: '', flagged: false, offset: 0, limit: 200 } },
  art: { kind: null, typeQ: '', limit: 100, offset: 0, rows: [], total: 0, q: '', sortKey: null, sortDir: 1, filters: [], hidden: null, friendly: true, tables: [] },
  custodyQ: '',
  gmode: 'tree', gThreats: false, gLabels: true, gHidden: new Set(), pendingFocus: null,
};
const VIEWS = ['overview', 'case', 'story', 'findings', 'graph', 'artifacts', 'custody'];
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

/* ═══════════════ API & Cache ═══════════════ */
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

function entry(key) { if (!S.cache.has(key)) S.cache.set(key, { rev: 0 }); return S.cache.get(key); }
function cached(key, name, loader) {
  const e = entry(key);
  if (!e[name]) e[name] = loader().catch((err) => { delete e[name]; throw err; });
  return e[name];
}
const getFindings = (k) => cached(k, 'findings', () => api(`/evidence/${k}/findings`));
const getSignals = (k) => cached(k, 'signals', () => api(`/evidence/${k}/signals`));
const getGraph = (k) => cached(k, 'graph', () => api(`/evidence/${k}/graph`));
const getStatus = (k) => cached(k, 'status', () => api(`/evidence/${k}/analysis`));
const getTables = (k) => cached(k, 'tables', () => api(`/evidence/${k}/tables`));
const getIncidents = (k) => cached(k, 'incidents', () => api(`/evidence/${k}/incidents`));
const getTypes = (k) => getTables(k).then((ts) => ts.map((x) => ({ artifact_type: x.artifact_type, n: x.rows })));

function flagsFrom(findings) {
  const m = new Map();
  for (const f of findings || []) for (const id of f.entities || []) {
    const cur = m.get(id);
    if (!cur || SEV_RANK[f.severity] > SEV_RANK[cur]) m.set(id, sevOf(f.severity));
  }
  return m;
}

/* ═══════════════ Shell & Chrome ═══════════════ */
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
  $('#app').classList.toggle('is-collapsed', S.collapsed);
  $('#brand').replaceChildren(brandMark());
  $('#btn-collapse').replaceChildren(icon('sidebar'));
  $('#btn-collapse').setAttribute('aria-expanded', String(!S.collapsed));
  $('#ev-icon').replaceChildren(icon('chip'));
  $('#btn-register').replaceChildren(icon('plus'), h('span', null, t('btn.register')));
  $('#btn-cmd').replaceChildren(icon('search'), h('span', null, t('btn.cmd')), h('kbd', { class: 'kbd' }, 'Ctrl+K'));
  $('#btn-cmd-rail').replaceChildren(icon('cmd'), h('span', { class: 'nav-label' }, t('btn.cmd')), h('kbd', { class: 'nav-kbd' }, 'K'));
  $('#btn-report-top').replaceChildren(icon('external'), h('span', null, t('btn.report')));
  $('#btn-report-top').disabled = !S.ev;

  for (const id of ['find-search-icon', 'sig-search-icon', 'g-search-icon', 'art-search-icon', 'type-search-icon', 'tl-search-icon', 'cu-search-icon', 'cmd-search-icon']) {
    const el = $('#' + id);
    if (el) el.replaceChildren(icon('search'));
  }

  $('#btn-theme').replaceChildren(icon(S.theme === 'dark' ? 'sun' : 'moon'), h('span', { class: 'nav-label' }, t('aria.theme')));
  $('#btn-theme').setAttribute('aria-label', t('aria.theme'));
  $('#btn-lang').replaceChildren(h('span', { class: 'mono' }, S.lang === 'ar' ? 'EN' : 'ع'), h('span', { class: 'nav-label' }, t('aria.lang')));
  $('#btn-lang').setAttribute('aria-label', t('aria.lang'));

  $('#rail-nav').replaceChildren(...VIEWS.map((v, idx) => h('button', {
    class: 'rail-btn', type: 'button', 'data-view': v, 'aria-current': S.view === v ? 'page' : null, title: t('nav.' + v),
    onclick: () => setView(v),
  }, icon(v), h('span', { class: 'nav-label' }, t('nav.' + v)), h('kbd', { class: 'nav-kbd' }, String(idx + 1)))));

  const run = S.job.status === 'running';
  const b = $('#btn-analyze');
  b.replaceChildren(icon('play'), h('span', null, t('btn.analyze')));
  b.disabled = run || !S.ev;
  $('#btn-register-2').replaceChildren(icon('plus'), t('btn.register'));
  for (const b2 of $$('.dlg .btn-ghost')) b2.formNoValidate = true;
}

function renderTopbar() {
  if (S.meta) {
    $('#case-name').textContent = S.meta.name || '—';
    $('#case-sub').textContent = `schema ${S.meta.schema_version ?? '?'} · ${fmtTime(S.meta.created_at)}`;
    const cp = $('#custody-pill');
    const entries = S.meta.custody_entries;
    if (entries != null) {
      cp.className = 'custody-pill ok';
      cp.replaceChildren(icon('verified'), t('cu.pill.ok', { n: nf.format(entries) }));
    } else {
      cp.className = 'custody-pill bad';
      cp.replaceChildren(icon('alert'), t('cu.pill.bad'));
    }
  }
  const sel = $('#ev-select');
  sel.replaceChildren(...(S.evs.length
    ? S.evs.map((e) => h('option', { value: e.cache_key }, `${e.kind} · ${base(e.path)} (${fmtSize(e.size)})`))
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
  if (!VIEWS.includes(v)) v = 'overview';
  S.view = v;
  sstore('dfp.view', v);
  $$('.rail-btn[data-view]').forEach((b) => b.setAttribute('aria-current', b.dataset.view === v ? 'page' : 'false'));
  $$('.page').forEach((p) => p.classList.toggle('hidden', p.dataset.page !== v));
  if (v !== 'graph' && gv) gv.stop();
  if (v !== 'overview' && miniGV) miniGV.stop();
  renderView();
}

function renderView() {
  const fn = {
    overview: renderOverview,
    case: renderSimple,
    story: renderStory,
    findings: renderFindings,
    graph: renderGraph,
    artifacts: renderArtifacts,
    custody: renderCustody,
  }[S.view];
  return fn ? fn() : null;
}

function refreshAll() { buildChrome(); renderTopbar(); renderView(); }

/* ═══════════════ Shared Helpers ═══════════════ */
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
function goFinding(id) { S.findTab = 'hyps'; S.fsel = id; setView('findings'); }
function goGraphFor(entities, finding) { S.pendingFocus = { ids: entities || [], finding }; setView('graph'); }
function goArtifacts(kind, q) {
  if (kind && kind !== S.art.kind) resetArt(kind);
  S.art.offset = 0; S.art.q = q || ''; S.art.sortKey = null; S.art.filters = [];
  setView('artifacts');
}
function attackLink(tech) {
  if (!/^T\d{4}(\.\d{3})?$/.test(tech || '')) return h('span', { class: 'chip' }, tech);
  return h('a', { class: 'chip', href: 'https://attack.mitre.org/techniques/' + tech.replace('.', '/') + '/', target: '_blank', rel: 'noopener noreferrer' }, tech, icon('external'));
}

/* ═══════════════ Overview ═══════════════ */
function renderRunlog() {
  const j = S.job, ol = $('#runlog'), badge = $('#run-badge');
  const rows = [];
  for (const p of j.progress || []) rows.push({ st: String(p.status || '').toLowerCase(), head: p.phase, msg: p.message, ts: p.ts ? new Date(p.ts * 1000).toLocaleTimeString(locale()) : '' });
  for (const [k, v] of Object.entries(j.failures || {})) rows.push({ st: 'error', head: `${k} · ${t('run.failed')}`, msg: v });
  for (const [k, v] of Object.entries(j.skipped || {})) rows.push({ st: 'skip', head: `${k} · ${t('run.skipped')}`, msg: v });
  badge.textContent = t('job.' + (j.status === 'running' || j.status === 'done' || j.status === 'error' ? j.status : 'idle'));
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
      h('div', { class: 'evrow-meta' },
        h('span', { class: 'tag is-' + e.kind }, e.kind),
        e.host_id ? h('span', { class: 'ltr' }, e.host_id) : null,
        h('span', null, `${t('ev.size')} ${fmtSize(e.size)}`),
        h('span', null, `${t('ev.added')} ${fmtTime(e.registered_at)}`),
        e.sha256 ? h('button', { type: 'button', class: 'chip', title: e.sha256, onclick: () => copy(e.sha256) }, 'sha256 ' + e.sha256.slice(0, 10) + '…') : h('span', { class: 'ltr mono' }, t('ev.hashing')))),
    e.cache_key === S.ev
      ? h('span', { class: 'pill s-ok' }, t('ev.active'))
      : h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => { S.ev = e.cache_key; sstore('dfp.ev', S.ev); refreshAll(); } }, t('btn.select')))));
}

function ensureMini() {
  if (miniGV) return miniGV;
  const host = $('#mini-graph');
  const cv = h('canvas', { 'aria-hidden': 'true' });
  host.replaceChildren(cv);
  miniGV = new GraphView(cv, { interactive: false, labels: false, shift: 0 });
  miniGV.setMode('tree');
  const go = () => setView('graph');
  host.addEventListener('click', go);
  host.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
  return miniGV;
}

function renderEmptyMap() {
  const host = $('#mini-graph');
  const stages = [
    ['chip', 'ov.map.source'], ['artifacts', 'ov.map.artifacts'],
    ['tree', 'ov.map.tree'], ['findings', 'ov.map.findings'],
  ];
  host.querySelector('.ov-pipeline')?.remove();
  host.append(h('div', { class: 'ov-pipeline', 'aria-label': t('ov.map.title') },
    h('div', { class: 'pipeline-heading' }, h('span', null, 'DFP / PIPELINE'), h('h2', null, t('ov.map.title'))),
    h('ol', { class: 'pipeline-stages' }, stages.map(([ic, key], i) => h('li', { class: 'pipeline-stage' },
      h('span', { class: 'pipeline-icon' }, icon(ic)),
      h('div', null, h('span', { class: 'pipeline-index mono' }, String(i + 1).padStart(2, '0')), h('span', { class: 'pipeline-label' }, t(key))))))));
}

async function renderOverview() {
  const tok = ++S._tok;
  renderRunlog(); renderEvList();
  const mini = ensureMini();
  const ev = S.evs.find((e) => e.cache_key === S.ev);

  const setHero = (badgeEl, title, lede, actions, kpis) => {
    $('#ov-badge').replaceChildren(...(badgeEl ? [badgeEl] : []));
    $('#ov-title').textContent = title;
    $('#ov-lede').textContent = lede;
    $('#ov-actions').replaceChildren(...(actions || []));
    $('#ov-kpis').replaceChildren(...(kpis || []).map(([v, l]) => h('div', { class: 'kpi' }, h('b', null, nf.format(v)), h('span', null, l))));
  };

  if (!ev) {
    setHero(
      h('span', { class: 'pill is-neutral' }, t('job.idle')),
      t('ov.t.none'), t('ov.l.none'),
      [h('button', { class: 'btn btn-primary', type: 'button', onclick: () => $('#btn-register').click() }, icon('plus'), t('btn.register'))],
      [],
    );
    mini.setData([], []); mini.stop();
    $('#ov-graph-hint').textContent = '';
    renderEmptyMap();
    $('#sevbar').replaceChildren(); $('#sevlegend').replaceChildren(); $('#ov-tactics').replaceChildren();
    $('#toplist').replaceChildren(h('li', { class: 'muted' }, t('ov.nofind')));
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
  const hitTactics = new Set();
  findings.forEach((f) => {
    c[sevOf(f.severity)]++;
    (f.attack || []).forEach((a) => {
      if (a.tactic) hitTactics.add(a.tactic);
    });
  });

  const procs = graph.nodes.filter((n) => n.kind === 'process').length;
  const eps = graph.nodes.filter((n) => n.kind === 'endpoint').length;
  const files = graph.nodes.filter((n) => n.kind === 'file').length;
  const analyzed = sR.status === 'fulfilled' ? sR.value.analyzed : false;

  if (busy) {
    setHero(h('span', { class: 'pill s-medium' }, t('job.running')), t('job.running'), t('msg.busy'), [], []);
  } else if (!analyzed) {
    setHero(
      h('span', { class: 'pill is-neutral' }, ev.kind),
      t('ov.t.ready'), t('ov.l.ready'),
      [h('button', { class: 'btn btn-primary', type: 'button', onclick: () => $('#btn-analyze').click() }, icon('play'), t('btn.start'))],
      [],
    );
  } else {
    const level = c.high ? 'high' : c.medium ? 'medium' : c.low ? 'low' : 'ok';
    const badge = c.high ? sevPill('high') : c.medium ? sevPill('medium') : c.low ? sevPill('low') : h('span', { class: 'pill s-ok' }, t('ov.t.clean'));
    const title = c.high === 1 ? t('ov.t.high1') : c.high ? t('ov.t.high', { n: c.high }) : t('ov.t.clean');
    setHero(
      badge,
      title,
      t('ov.l.found', { p: nf.format(procs), e: nf.format(eps), f: nf.format(files) }),
      [
        h('button', { class: 'btn btn-primary btn-sm', type: 'button', onclick: () => setView(findings.length ? 'findings' : 'artifacts') }, icon(findings.length ? 'findings' : 'artifacts'), t(findings.length ? 'ov.viewall' : 'ov.explore')),
        h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => setView('graph') }, icon('graph'), t('btn.graph')),
        h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: openReport }, icon('external'), t('btn.report')),
      ],
      [[procs, t('kpi.proc')], [eps, t('kpi.end')], [files, t('kpi.file')], [graph.edges.length, t('kpi.rel')], [findings.length, t('kpi.find')]],
    );
    void level;
  }

  const sig = ev.cache_key + ':' + entry(ev.cache_key).rev;
  $('#mini-graph').querySelector('.ov-pipeline')?.remove();
  if (graph.nodes.length) {
    if (mini._sig !== sig) { mini._sig = sig; mini.setData(graph.nodes, graph.edges, flagsFrom(findings)); }
    $('#ov-graph-hint').textContent = t('ov.graph.hint');
    mini.start(); mini.resize();
  } else {
    mini.setData([], []); mini.stop();
    $('#ov-graph-hint').textContent = '';
    renderEmptyMap();
  }

  const bar = $('#sevbar');
  bar.setAttribute('aria-label', ['high', 'medium', 'low'].map((s) => `${t('sev.' + s)} ${c[s]}`).join(', '));
  bar.replaceChildren(...['high', 'medium', 'low'].filter((s) => c[s]).map((s) => { const i = h('i', { class: 's-' + s }); i.style.flex = `${c[s]} 1 0`; return i; }));
  if (!findings.length) bar.replaceChildren(h('i'));
  $('#sevlegend').replaceChildren(...['high', 'medium', 'low'].map((s) => h('li', null, h('span', { class: 'dot s-' + s }), t('sev.' + s), h('b', null, c[s]))));

  // ATT&CK tactics mini coverage
  const incList = await getIncidents(ev.cache_key).catch(() => []);
  incList.forEach((inc) => (inc.stages || []).forEach((st) => hitTactics.add(st)));
  $('#ov-tactics').replaceChildren(...TACTICS.map((ta) => h('span', { class: 'tactic-cell' + (hitTactics.has(ta) ? ' on' : ''), title: t('ta.' + ta) }, t('ta.' + ta))));

  $('#toplist').replaceChildren(...(findings.length ? findings.slice(0, 5).map((f) => h('li', {
    tabindex: 0, onclick: () => goFinding(f.finding_id),
    onkeydown: (e) => { if (e.key === 'Enter') goFinding(f.finding_id); },
  }, h('span', { class: 'dot s-' + sevOf(f.severity) }), h('span', { class: 'tl-title' }, f.title || f.hypothesis_id), h('span', { class: 'tl-score' }, fmtN(f.score)))) : [h('li', { class: 'muted' }, t('ov.nofind'))]));

  const max = Math.max(1, ...types.map((x) => x.n));
  $('#art-bars').replaceChildren(...(types.length ? types.slice(0, 8).map((x) => {
    const fill = h('i'); fill.style.width = Math.max(2, (x.n / max) * 100) + '%';
    return h('li', { tabindex: 0, onclick: () => goArtifacts(x.artifact_type) },
      h('span', { class: 'bar-name ltr' }, x.artifact_type), h('span', { class: 'bar-track' }, fill), h('span', { class: 'bar-n' }, nf.format(x.n)));
  }) : [h('li', { class: 'muted' }, t('ov.noart'))]));
}

/* ═══════════════ Plain Summary ═══════════════ */
async function renderSimple() {
  const tok = ++S._tok, box = $('#case-simple');
  $('#btn-simple-report').replaceChildren(icon('external'), t('btn.report'));
  $('#btn-simple-report').disabled = !S.ev;
  $('#btn-simple-tech').replaceChildren(icon('findings'), t('ov.viewall'));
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
  incidents.forEach((i) => { c[sevOf(i.severity)] = Math.max(c[sevOf(i.severity)], 1); });
  const level = c.high ? 'high' : c.medium ? 'medium' : c.low ? 'low' : 'none';
  const procs = graph.nodes.filter((n) => n.kind === 'process').length;
  const eps = graph.nodes.filter((n) => n.kind === 'endpoint').length;

  const groups = new Map();
  for (const f of findings) {
    const cat = catOf(f.hypothesis_id), sev = sevOf(f.severity);
    const g = groups.get(cat) || { cat, sev, items: [], who: new Set(), why: [], benign: new Set() };
    if (SEV_RANK[sev] > SEV_RANK[g.sev]) g.sev = sev;
    g.items.push(f);
    (f.chain || []).forEach((x) => { if (x.label) g.who.add(x.label); });
    (f.chain || []).filter((x) => x.counted !== false && x.summary).forEach((x) => { if (!g.why.includes(x.summary)) g.why.push(x.summary); });
    (f.benign || []).forEach((b) => g.benign.add(b));
    groups.set(cat, g);
  }
  const list = [...groups.values()].sort((a, b) => SEV_RANK[b.sev] - SEV_RANK[a.sev] || Math.max(...b.items.map((f) => f.score)) - Math.max(...a.items.map((f) => f.score)));
  const txt = CAT_TEXT[S.lang] || CAT_TEXT.en;

  const root = h('div', { class: 'simple' });
  root.append(h('section', { class: 'verdict lv-' + level },
    h('h1', null, t('sm.v.' + level)),
    h('p', null, t('sm.v.' + level + '.d')),
    h('div', { class: 'verdict-meta' },
      level !== 'none' ? h('span', null, t('sm.counts', { s: c.high, m: c.medium, l: c.low })) : null,
      h('span', null, t('sm.scope', { p: nf.format(procs), e: nf.format(eps) }))),
    Object.keys(status.failures || {}).length || status.budget_exhausted
      ? h('p', { class: 'incomplete' }, t('sm.incomplete', { n: Object.keys(status.failures || {}).length })) : null,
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
        h('div', { class: 'sm-card-head' },
          h('span', { class: 'sm-badge lv-' + g.sev }, t('sm.lvl.' + g.sev)),
          h('span', { class: 'sm-conf' }, t('sm.conf.' + g.sev)),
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

/* ═══════════════ Findings & Signals ═══════════════ */
async function renderFindings() {
  const tab = S.findTab === 'sigs' ? 'sigs' : 'hyps';
  $('#find-tabs').replaceChildren(...['hyps', 'sigs'].map((k) => h('button', {
    type: 'button', role: 'tab', 'aria-pressed': tab === k ? 'true' : 'false',
    onclick: () => { S.findTab = k; renderFindings(); },
  }, t('fd.tab.' + k))));
  $('#find-hint').textContent = t('fd.hint.' + tab);
  $('#find-hyps').classList.toggle('hidden', tab !== 'hyps');
  $('#find-sigs').classList.toggle('hidden', tab !== 'sigs');
  return tab === 'hyps' ? renderHypothesesTab() : renderSignalsTab();
}

async function renderHypothesesTab() {
  const tok = ++S._tok;
  if (!S.ev) { $('#flist').replaceChildren(empty(t('ev.none'), t('ev.none.d'))); $('#fdetail').replaceChildren(); $('#sev-seg').replaceChildren(); return; }
  try { S.flist = await getFindings(S.ev); }
  catch (e) { if (tok === S._tok) { $('#flist').replaceChildren(emptyFor(e)); $('#fdetail').replaceChildren(); } return; }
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
  $('#sev-seg').replaceChildren(...['all', 'high', 'medium', 'low'].map((k) => h('button', {
    type: 'button', 'aria-pressed': S.sev === k ? 'true' : 'false',
    onclick: () => { S.sev = k; drawFindings(); },
  }, t('sev.' + k), h('span', { class: 'cnt' }, counts[k]))));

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
    },
    h('div', { class: 'fitem-title' }, f.title || f.hypothesis_id),
    h('span', { class: 'fitem-score' }, fmtN(f.score)),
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
    h('button', { class: 'btn btn-primary btn-sm', type: 'button', onclick: () => goGraphFor(f.entities, f) }, icon('graph'), t('btn.graph')),
    h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: openReport }, icon('external'), t('btn.report'))));
  if (v.cluster) root.append(h('p', { class: 'note' }, t('fd.cluster', { n: v.cluster.size })));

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
        h('td', { class: 'ltr' }, (m.labels || []).join(', ') || (m.entities || []).join(', ')),
        h('td', { class: 'ltr mono' }, fmtN(m.score)),
        h('td', null, h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => goGraphFor(m.entities, f) }, t('btn.graph')))))))));
  }
  root.append(h('p', { class: 'note fd-sec' }, t('fd.note')));
  return root;
}

async function renderSignalsTab() {
  const tok = ++S._tok, box = $('#sig-table');
  if (!S.ev) { box.replaceChildren(empty(t('ev.none'), t('ev.none.d'))); $('#sig-groups').replaceChildren(); return; }
  let sigs;
  try { sigs = await getSignals(S.ev); }
  catch (e) { if (tok === S._tok) box.replaceChildren(emptyFor(e)); return; }
  if (tok !== S._tok) return;

  const grps = ['', ...new Set(sigs.map((s) => s.grp).filter(Boolean))].sort();
  $('#sig-groups').replaceChildren(...grps.map((g) => h('button', {
    type: 'button', 'aria-pressed': S.sigGrp === g ? 'true' : 'false',
    onclick: () => { S.sigGrp = g; renderSignalsTab(); },
  }, g || t('sev.all'))));

  const q = S.sigQ.trim().toLowerCase();
  const rows = sigs.filter((s) => {
    if (S.sigGrp && s.grp !== S.sigGrp) return false;
    if (!q) return true;
    return [s.signal_id, s.grp, s.entity_id, s.summary].join(' ').toLowerCase().includes(q);
  });

  if (!rows.length) { box.replaceChildren(empty(t('sig.none'), t('sig.none.d'))); return; }
  box.replaceChildren(h('table', { class: 'grid' },
    h('thead', null, h('tr', null, [t('sig.col.id'), t('sig.col.grp'), t('sig.col.w'), t('sig.col.ent'), t('sig.col.sum')].map((x) => h('th', null, x)))),
    h('tbody', null, rows.slice(0, 500).map((s) => h('tr', { onclick: () => { if (s.entity_id) goGraphFor([s.entity_id]); } },
      h('td', { class: 'is-mono' }, s.signal_id),
      h('td', null, h('span', { class: 'tag' }, s.grp || '—')),
      h('td', { class: 'is-mono' }, fmtN(s.weight)),
      h('td', { class: 'is-mono', title: s.entity_id || '' }, s.entity_id || '—'),
      h('td', { title: s.summary || '' }, s.summary || ''))))));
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
    tool('tag', 'gr.labels', S.gLabels, () => { S.gLabels = !S.gLabels; gv.setLabelsVisible(S.gLabels); buildGraphChrome(); }),
  );
  const kindRow = (kind, cls, key) => h('div', { class: 'lg-row' }, h('button', {
    type: 'button', 'aria-pressed': S.gHidden.has(kind) ? 'false' : 'true',
    onclick: () => {
      S.gHidden.has(kind) ? S.gHidden.delete(kind) : S.gHidden.add(kind);
      gv.setKindHidden(kind, S.gHidden.has(kind));
      buildGraphChrome(); updateGraphStats();
    },
  }, h('span', { class: 'lg-ln ' + cls }), t(key)));
  $('#glegend').replaceChildren(
    h('div', { class: 'lg-row' }, h('span', { class: 'lg-sw proc' }), t('gr.proc')),
    h('div', { class: 'lg-row' }, h('span', { class: 'lg-sw end' }), t('gr.end')),
    h('div', { class: 'lg-row' }, h('span', { class: 'lg-sw file' }), t('gr.file')),
    h('div', { class: 'lg-row' }, h('span', { class: 'lg-sw flag' }), t('gr.flag')),
    h('div', { class: 'lg-sep' }),
    kindRow('parent_of', 'parent', 'gr.parent'),
    kindRow('connected_to', 'conn', 'gr.conn'),
    kindRow('handle_to', 'handle dash', 'gr.handle'),
    kindRow('file_ops', 'file dash', 'gr.fileops'));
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
  gv = new GraphView($('#gcanvas'), { labels: S.gLabels });
  gv.onSelect = (n) => { if (n) showNodeDrawer(n); else { gv.clearFocus(); hideDrawer(); } };
  gv.onChange = () => { updateGraphStats(); };
  gv.onHover = (n, x, y) => {
    const tip = $('#gtip');
    if (!n) { tip.classList.add('hidden'); return; }
    tip.replaceChildren(h('b', { class: 'ltr' }, n.label), h('span', null, [n.kind, n.props && n.props.pid != null ? 'pid ' + n.props.pid : null].filter(Boolean).join(' · ')));
    tip.classList.remove('hidden');
    const W = $('#gstage').clientWidth;
    tip.style.left = Math.min(x + 16, W - tip.offsetWidth - 10) + 'px';
    tip.style.top = Math.max(8, y + 16) + 'px';
  };
  let timer = 0;
  const badge = $('#g-match-count');
  $('#g-search').addEventListener('input', (e) => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      const n = gv.setQuery(e.target.value);
      badge.textContent = e.target.value.trim() ? String(n) : '';
      badge.classList.toggle('hidden', !e.target.value.trim());
    }, 100);
  });
  $('#g-search').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { gv.setQuery(e.target.value); const m = gv.firstMatch(); if (m) gv.select(m, { focus: true }); }
    if (e.key === 'Escape') { e.target.value = ''; gv.setQuery(''); badge.classList.add('hidden'); }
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
    gv.setLabelsVisible(S.gLabels);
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
  const relText = (nb) => {
    if (nb.kind === 'parent_of') return t(nb.dir === 'in' ? 'rel.parent' : 'rel.child');
    if (nb.kind === 'connected_to') return t('rel.conn');
    if (nb.kind === 'executed_from') return t('rel.exec');
    if (nb.kind === 'read') return t('rel.read');
    if (nb.kind === 'wrote') return t('rel.wrote');
    return t(nb.dir === 'out' ? 'rel.handle' : 'rel.handled');
  };
  const nbs = gv.neighbors(n).sort((a, b) => a.kind.localeCompare(b.kind) || a.node.label.localeCompare(b.node.label));
  const p = n.props || {};
  const info = {}; info[t('gr.kind')] = n.kind;
  if (p.pid != null) info[t('gr.pid')] = p.pid;
  if (p.image_path) info[t('gr.path')] = p.image_path;
  info[t('gr.id')] = n.id;
  for (const [k, v] of Object.entries(p)) if (!['pid', 'image_path'].includes(k) && v != null) info[k] = v;
  drawerShell(n.label,
    n.sev ? h('div', { class: 'chips' }, sevPill(n.sev)) : null,
    h('div', { class: 'sub-h' }), kv(info),
    sevs.length ? [h('h3', { class: 'sub-h' }, t('gr.findings')), h('ul', { class: 'nb-list' }, sevs.map((f) => h('li', { onclick: () => goFinding(f.finding_id) }, h('span', { class: 'dot s-' + sevOf(f.severity) }), f.title || f.hypothesis_id, h('span', { class: 'nb-k' }, fmtN(f.score)))))] : null,
    nbs.length ? [h('h3', { class: 'sub-h' }, `${t('gr.links')} · ${nbs.length}`), h('ul', { class: 'nb-list' }, nbs.slice(0, 60).map((nb) => h('li', { onclick: () => gv.select(nb.node, { focus: true }) }, h('span', { class: 'ltr' }, nb.node.label), h('span', { class: 'nb-k' }, relText(nb)))))] : null,
    n.kind === 'process'
      ? h('div', { class: 'drawer-actions' }, h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => goArtifacts('process', p.pid != null ? String(p.pid) : '') }, t('btn.artifacts')))
      : n.kind === 'file'
        ? h('div', { class: 'drawer-actions' }, h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => goArtifacts('file_record', n.label) }, t('btn.artifacts')))
        : null);
}

/* ═══════════════ Artifacts Workbench ═══════════════ */
const colLabel = (c) => { const x = COLS[c]; return S.art.friendly && x ? x[S.lang === 'ar' ? 1 : 0] : c; };
const colHelp = (c) => { const x = COLS[c]; return x ? `${c} — ${x[S.lang === 'ar' ? 3 : 2]}` : c; };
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

function renderTypeList() {
  const tables = S.art.tables || [];
  const tq = (S.art.typeQ || '').trim().toLowerCase();
  const filtered = tq ? tables.filter((x) => x.artifact_type.toLowerCase().includes(tq)) : tables;
  $('#art-type-count').textContent = nf.format(tables.length);
  const pick = (k) => { resetArt(k); renderArtifacts(); };
  $('#typelist').replaceChildren(...(filtered.length ? filtered.map((x) => h('li', {
    role: 'option', tabindex: 0, 'aria-selected': x.artifact_type === S.art.kind ? 'true' : 'false',
    title: x.files.map((f) => `${f.extractor_id} v${f.extractor_version}`).join(', '),
    onclick: () => pick(x.artifact_type),
    onkeydown: (e) => { if (e.key === 'Enter') pick(x.artifact_type); },
  }, h('span', { class: 'tn ltr' }, x.artifact_type), h('span', { class: 'tc' }, nf.format(x.rows)))) : [empty(t('ov.noart'))]));
}

async function renderArtifacts() {
  const tok = ++S._tok, wrap = $('#art-wrap');
  closePop(); $('#art-drawer').classList.add('hidden');
  $('#art-cols').replaceChildren(t('ex.columns') + ' ▾');
  $('#art-labels').replaceChildren(t(S.art.friendly ? 'ex.labels.friendly' : 'ex.labels.raw'));
  $('#art-labels').setAttribute('aria-pressed', String(!!S.art.friendly));
  $('#art-export').replaceChildren(icon('copy'), t('ex.export'));

  if (!S.ev) {
    $('#typelist').replaceChildren(empty(t('ev.none')));
    wrap.replaceChildren(empty(t('ev.none.d')));
    $('#art-pager').replaceChildren(); $('#art-title').textContent = ''; $('#art-about').replaceChildren(); $('#art-type-count').textContent = '0';
    return;
  }
  try { S.art.tables = await getTables(S.ev); }
  catch (e) { if (tok === S._tok) { $('#typelist').replaceChildren(emptyFor(e)); wrap.replaceChildren(emptyFor(e)); } return; }
  if (tok !== S._tok) return;

  const tables = S.art.tables;
  if (!tables.some((x) => x.artifact_type === S.art.kind)) resetArt(tables[0] ? tables[0].artifact_type : null);
  if (!S.art.hidden) S.art.hidden = new Set(DEFAULT_HIDDEN);
  renderTypeList();

  const info = artInfo();
  $('#art-title').textContent = S.art.kind || '';
  const hint = ((ART_HINT[S.lang] || ART_HINT.en)[S.art.kind]) || null;
  put($('#art-about'),
    hint ? [h('p', null, h('b', null, t('ex.what') + ': '), hint[0]), h('p', null, h('b', null, t('ex.look') + ': '), hint[1])] : null,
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
    a.rows = d.rows; a.total = d.total; a.capped = d.total_capped; a.ms = d.ms;
    a.shown = d.columns.filter((c) => c !== 'extractor_id' || !S.art.hidden.has('extractor_id'));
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
  const a = S.art, wrap = $('#art-wrap'), rows = a.rows, cols = a.shown || [];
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

function addFilter(f) {
  S.art.filters = [...S.art.filters.filter((x) => !(x.c === f.c && x.op === f.op)), f];
  S.art.offset = 0; closePop(); drawFilterChips(); loadArtifactPage();
}
function drawFilterChips() {
  const a = S.art, box = $('#art-filters');
  box.classList.toggle('hidden', !a.filters.length);
  put(box, a.filters.map((f, i) => h('span', { class: 'fchip' }, h('b', null, colLabel(f.c)), ' ', t(OP_KEYS[f.op]),
    f.v !== undefined && f.v !== '' && f.op !== 'empty' && f.op !== 'notempty' ? ' ' : '',
    h('span', { class: 'ltr mono' }, f.op === 'empty' || f.op === 'notempty' ? '' : f.v),
    h('button', { type: 'button', 'aria-label': t('btn.clear'), onclick: () => { a.filters.splice(i, 1); a.offset = 0; drawFilterChips(); loadArtifactPage(); } }, '✕'))),
  a.filters.length > 1 ? h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => { a.filters = []; a.offset = 0; drawFilterChips(); loadArtifactPage(); } }, t('ex.clearall')) : null);
}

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
  put(p, h('div', { class: 'pop-head' }, h('b', null, colLabel(c)), h('span', { class: 'muted ltr' }, c)),
    COLS[c] ? h('p', { class: 'pop-help' }, COLS[c][S.lang === 'ar' ? 3 : 2]) : null,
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
      h('input', { type: 'checkbox', checked: a.hidden.has(c.name) ? null : true, onchange: (e) => { e.target.checked ? a.hidden.delete(c.name) : a.hidden.add(c.name); loadArtifactPage(); } }),
      h('span', null, colLabel(c.name), h('i', { class: 'ltr' }, c.name))))));
  placePop(anchor);
}

async function openArtifactRow(r) {
  const d = $('#art-drawer'), a = S.art;
  put(d, h('div', { class: 'dr-head' }, h('h3', { class: 'ltr' }, a.kind), h('button', { class: 'dr-close', type: 'button', 'aria-label': 'Close', onclick: () => d.classList.add('hidden') }, icon('close'))), h('p', { class: 'muted' }, '…'));
  d.classList.remove('hidden');
  let full = r;
  try { full = (await api(`/evidence/${S.ev}/tables/${encodeURIComponent(a.kind)}/row?` + new URLSearchParams({ f: r._f, n: String(r._n) }))).row; } catch { /* keep page values */ }
  const pid = full.owner_pid ?? full.pid, eid = full.owner_entity_id || full.entity_id;
  const others = (a.tables || []).filter((x) => x.artifact_type !== a.kind && x.columns && x.columns.some((c) => c.name === 'owner_pid' || c.name === 'pid'));
  const dl = h('dl', { class: 'kv' });
  for (const [k, v] of Object.entries(full)) {
    if (v == null || v === '' || ['evidence_key', 'extractor_version', 'run_id'].includes(k)) continue;
    dl.append(h('dt', { title: colHelp(k) }, colLabel(k)), h('dd', null, typeof v === 'object' ? JSON.stringify(v) : String(v)));
  }
  put(d, h('div', { class: 'dr-head' }, h('h3', { class: 'ltr' }, a.kind), h('button', { class: 'dr-close', type: 'button', 'aria-label': 'Close', onclick: () => d.classList.add('hidden') }, icon('close'))), dl,
    pid != null && others.length ? [h('h3', { class: 'sub-h' }, `${t('ex.related')} · PID ${pid}`),
      h('div', { class: 'chips ltr' }, others.map((x) => h('button', {
        class: 'chip is-entity', type: 'button',
        onclick: () => {
          const colName = x.columns.some((c) => c.name === 'owner_pid') ? 'owner_pid' : 'pid';
          resetArt(x.artifact_type); S.art.filters = [{ c: colName, op: 'eq', v: String(pid) }]; renderArtifacts();
        },
      }, `${x.artifact_type} (${nf.format(x.rows)})`)))] : null,
    h('div', { class: 'drawer-actions' }, h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => copy(JSON.stringify(full, null, 2)) }, icon('copy'), t('art.json')),
      eid ? h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => goGraphFor([eid]) }, icon('graph'), t('ex.openGraph')) : null));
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

/* ═══════════════ Attack Story & Timeline ═══════════════ */
const tacticName = (x) => t('ta.' + x);
function goStory(id) { S.story.sel = id || S.story.sel; S.story.tab = 'inc'; setView('story'); }

function stageStrip(stages, mini) {
  const on = new Set(stages);
  return h('ol', { class: 'kc' + (mini ? ' kc-mini' : ''), 'aria-label': t('st.stages') },
    TACTICS.map((k) => h('li', { class: on.has(k) ? 'on' : '', title: tacticName(k) }, mini ? null : h('span', null, tacticName(k)))));
}

function incidentTitle(inc, findings) {
  if ((inc.stages || []).length >= 3) return t('st.title', { s: inc.stages.slice(0, 4).map(tacticName).join(' → ') + (inc.stages.length > 4 ? ' …' : '') });
  const f = (findings || []).find((x) => (inc.finding_ids || []).includes(x.finding_id));
  return f ? (CAT_TEXT[S.lang] || CAT_TEXT.en)[catOf(f.hypothesis_id)][0] : inc.title;
}

async function renderStory() {
  const tab = S.story.tab === 'time' ? 'time' : 'inc';
  $('#story-tabs').replaceChildren(...['inc', 'time'].map((k) => h('button', {
    type: 'button', role: 'tab', 'aria-pressed': tab === k ? 'true' : 'false',
    onclick: () => { S.story.tab = k; renderStory(); },
  }, t('story.' + k))));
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
  list.replaceChildren(...incs.map((i) => h('li', {
    class: 'fitem s-' + sevOf(i.severity), role: 'option', tabindex: 0, 'aria-selected': i.incident_id === S.story.sel ? 'true' : 'false',
    onclick: () => pick(i.incident_id), onkeydown: (e) => { if (e.key === 'Enter') pick(i.incident_id); },
  },
  h('div', { class: 'fitem-title' }, incidentTitle(i, findings)),
  h('span', { class: 'fitem-score' }, fmtN(i.score)),
  h('div', { class: 'fitem-meta' }, stageStrip(i.stages, true), h('span', null, t('st.sum', { p: i.summary.processes, f: i.summary.findings, s: i.summary.signals, x: i.summary.patterns }).split(' · ')[0])))));
  const inc = incs.find((i) => i.incident_id === S.story.sel);
  det.replaceChildren(incidentDetail(inc, findings));
  det.scrollTop = 0;
}

function incidentDetail(inc, findings) {
  const sev = sevOf(inc.severity), sm = inc.summary || {}, parts = sm.score_parts || {};
  const startT = inc.start_time || inc.start, endT = inc.end_time || inc.end;
  const root = h('div');
  root.append(h('div', { class: 'fd-head' },
    h('div', null, h('h1', null, incidentTitle(inc, findings)),
      h('div', { class: 'fd-id' }, sevPill(sev),
        h('span', null, t('st.sum', { p: sm.processes ?? 0, f: sm.findings ?? 0, s: sm.signals ?? 0, x: sm.patterns ?? 0 })),
        startT ? h('span', { class: 'ltr' }, t('st.span', { a: fmtTime(startT), b: fmtTime(endT) })) : null)),
    h('div', { class: 'fd-score s-' + sev }, h('b', null, fmtN(inc.score)), h('span', null, t('fd.score')))));
  root.append(h('p', { class: 'note' }, t('st.explain')));
  root.append(h('div', { class: 'fd-actions' },
    h('button', { class: 'btn btn-primary btn-sm', type: 'button', onclick: () => goGraphFor(inc.entities, { title: incidentTitle(inc, findings), severity: inc.severity, chain: Object.entries(inc.labels || {}).map(([entity_id, label]) => ({ entity_id, label })) }) }, icon('graph'), t('btn.graph'))));
  root.append(h('section', { class: 'fd-sec' }, h('h2', null, t('st.stages')), stageStrip(inc.stages, false)));

  const live = ['findings', 'evidence', 'breadth', 'spread'].filter((k) => parts[k] != null);
  if (live.length) {
    const tot = live.reduce((s, k) => s + Math.max(0, parts[k]), 0) || 1, bar = h('div', { class: 'breakdown', role: 'img', 'aria-label': t('st.parts') });
    for (const k of live) {
      const d = h('div', { class: k === 'findings' ? 'bd-group' : k === 'breadth' ? 'bd-syn' : 'bd-prior' }, parts[k] / tot > 0.08 ? fmtN(parts[k]) : '');
      d.style.flex = `${Math.max(parts[k], 0.1)} 1 0`; d.title = `${t('st.p.' + k)}: ${fmtN(parts[k])}`; bar.append(d);
    }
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

async function renderTimelineTab() {
  const tok = ++S._tok, tl = S.story.tl, box = $('#tl-list');
  $('#tl-flagged').replaceChildren(t('tl.flagged'));
  $('#tl-flagged').setAttribute('aria-pressed', String(tl.flagged));
  $('#tl-search').value = tl.q;
  $('#tl-start').value = tl.start;
  $('#tl-end').value = tl.end;
  if (!S.ev) { box.replaceChildren(empty(t('ev.none'))); return; }

  const p = new URLSearchParams({ limit: String(tl.limit), offset: String(tl.offset) });
  if (tl.q.trim()) p.set('q', tl.q.trim());
  if (tl.start.trim()) p.set('start', tl.start.trim());
  if (tl.end.trim()) p.set('end', tl.end.trim());
  if (tl.kind) p.set('kinds', tl.kind);
  if (tl.flagged) p.set('only_flagged', 'true');
  box.classList.add('is-loading');

  let d;
  try { d = await api(`/evidence/${S.ev}/timeline?` + p); }
  catch (e) { if (tok === S._tok) { box.classList.remove('is-loading'); box.replaceChildren(emptyFor(e)); } return; }
  if (tok !== S._tok) return;
  box.classList.remove('is-loading');

  const fallbackKinds = (d.sources || []).map((s) => ({ process: 'process_start', userassist: 'program_run', shimcache: 'file_seen', kernel_module: 'module_timestamp' })[s]).filter(Boolean);
  const kinds = ['', ...(d.kinds && d.kinds.length ? d.kinds : fallbackKinds)];
  const kindLabel = (k) => {
    const key = 'tl.' + k;
    return (I18N[S.lang][key] || I18N.en[key]) ? t(key) : k.replace(/_/g, ' ');
  };
  $('#tl-kinds').replaceChildren(...kinds.map((k) => h('button', {
    type: 'button', 'aria-pressed': (tl.kind || '') === k ? 'true' : 'false',
    onclick: () => { tl.kind = k; tl.offset = 0; renderTimelineTab(); },
  }, k ? kindLabel(k) : t('tl.all'))));

  const max = Math.max(1, ...(d.buckets || [0]));
  $('#tl-density').replaceChildren(...(d.buckets || []).map((n) => { const b = h('i'); b.title = `${n} events`; b.style.height = Math.max(3, (n / max) * 100) + '%'; return b; }));
  put($('#tl-range'), d.range ? `${fmtTime(d.range.min)}  →  ${fmtTime(d.range.max)}` : null);

  if (!d.events.length) box.replaceChildren(empty(t('tl.none')));
  else box.replaceChildren(h('table', { class: 'grid' }, h('tbody', null, d.events.map((e) => h('tr', {
    class: e.flagged ? 'flag' : '', tabindex: 0,
    onclick: () => { if (e.entity_id) goGraphFor([e.entity_id]); },
  },
  h('td', { class: 'is-mono' }, fmtTime(e.t)),
  h('td', null, h('span', { class: 'tag' }, kindLabel(e.kind))),
  h('td', null, e.label || '—'),
  h('td', { class: 'is-mono', title: e.detail || '' }, e.detail || ''),
  h('td', { class: 'is-mono' }, e.pid ?? ''))))));

  const page = Math.floor(tl.offset / tl.limit) + 1, pages = Math.max(1, Math.ceil(d.total / tl.limit));
  put($('#tl-pager'), h('span', null, t('tl.rows', { n: nf.format(d.total) })), h('span', { class: 'sp' }), h('span', null, t('art.page', { p: page, t: pages })),
    h('button', { class: 'btn btn-ghost btn-sm', type: 'button', disabled: page <= 1, onclick: () => { tl.offset = Math.max(0, tl.offset - tl.limit); renderTimelineTab(); } }, t('art.prev')),
    h('button', { class: 'btn btn-ghost btn-sm', type: 'button', disabled: page >= pages, onclick: () => { tl.offset += tl.limit; renderTimelineTab(); } }, t('art.next')));
}

/* ═══════════════ Custody ═══════════════ */
async function renderCustody() {
  const tok = ++S._tok, ol = $('#chain'), vb = $('#verify');
  let entries;
  try { entries = await api('/custody'); }
  catch (e) { ol.replaceChildren(emptyFor(e)); vb.className = 'verify bad'; vb.replaceChildren(icon('alert'), t('cu.bad')); return; }
  if (tok !== S._tok) return;
  const n = S.meta && S.meta.custody_entries != null ? S.meta.custody_entries : entries.length;
  vb.className = 'verify ok'; vb.replaceChildren(icon('verified'), t('cu.ok', { n: nf.format(n) }));

  const q = (S.custodyQ || '').trim().toLowerCase();
  const list = q ? entries.filter((e) => JSON.stringify(e).toLowerCase().includes(q)) : entries;
  ol.replaceChildren(...list.slice().reverse().map((e) => h('li', { class: 'link' },
    h('div', { class: 'link-n' }, h('b', null, e.seq)),
    h('div', { class: 'link-body' },
      h('div', { class: 'link-top' }, h('span', { class: 'link-action' }, e.action), h('span', { class: 'link-actor' }, e.actor || 'system'), h('span', { class: 'link-time' }, fmtTime(e.ts))),
      e.details && Object.keys(e.details).length ? kv(e.details) : null,
      h('div', { class: 'link-hash ltr' },
        h('span', null, t('cu.hash') + ' ', h('button', { type: 'button', title: e.hash, onclick: () => copy(e.hash) }, String(e.hash || '').slice(0, 14))),
        h('span', null, t('cu.prev') + ' ', h('button', { type: 'button', title: e.prev_hash, onclick: () => copy(e.prev_hash) }, String(e.prev_hash || '').slice(0, 14))))))));
}

/* ═══════════════ Command Palette ═══════════════ */
function openCmdPalette() {
  const dlg = $('#dlg-cmd'), inp = $('#cmd-input');
  inp.value = '';
  renderCmdList('');
  dlg.showModal();
  inp.focus();
}

function renderCmdList(query) {
  const q = (query || '').trim().toLowerCase();
  const items = [];
  for (const v of VIEWS) items.push({ label: t('nav.' + v), sub: 'view', run: () => setView(v) });
  for (const e of S.evs) items.push({ label: `${e.kind}: ${base(e.path)}`, sub: 'evidence', run: () => { S.ev = e.cache_key; sstore('dfp.ev', S.ev); refreshAll(); } });
  const c = S.ev ? entry(S.ev) : null;
  if (c && S.flist) {
    for (const f of S.flist.slice(0, 20)) items.push({ label: f.title || f.hypothesis_id, sub: `${f.severity} · ${fmtN(f.score)}`, run: () => goFinding(f.finding_id) });
  }
  for (const tb of S.art.tables || []) {
    items.push({ label: tb.artifact_type, sub: `${nf.format(tb.rows)} rows`, run: () => goArtifacts(tb.artifact_type) });
  }
  const filtered = q ? items.filter((i) => (i.label + ' ' + i.sub).toLowerCase().includes(q)) : items;
  $('#cmd-list').replaceChildren(...filtered.slice(0, 24).map((it, idx) => h('li', {
    class: 'cmd-item' + (idx === 0 ? ' is-active' : ''), role: 'option', tabindex: 0,
    onclick: () => { $('#dlg-cmd').close(); it.run(); },
    onkeydown: (e) => { if (e.key === 'Enter') { $('#dlg-cmd').close(); it.run(); } },
  }, h('span', null, it.label), h('span', { class: 'cmd-item-sub' }, it.sub))));
}

/* ═══════════════ Job Polling & Actions ═══════════════ */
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
  $('#btn-brand').addEventListener('click', () => setView('overview'));
  $('#btn-collapse').addEventListener('click', () => {
    S.collapsed = !S.collapsed;
    store('dfp.collapsed', S.collapsed ? '1' : '0');
    buildChrome();
    if (gv) setTimeout(() => gv.resize(), 200);
    if (miniGV) setTimeout(() => miniGV.resize(), 200);
  });
  $('#ev-select').addEventListener('change', (e) => { S.ev = e.target.value || null; sstore('dfp.ev', S.ev || ''); S.fsel = null; refreshAll(); });
  $('#btn-register').addEventListener('click', () => $('#dlg-register').showModal());
  $('#btn-register-2').addEventListener('click', () => $('#dlg-register').showModal());
  $('#btn-analyze').addEventListener('click', () => { if (!S.ev) { toast(t('msg.noev'), true); return; } $('#dlg-analyze').showModal(); });
  $('#btn-report-top').addEventListener('click', openReport);
  $('#btn-simple-report').addEventListener('click', openReport);
  $('#btn-simple-tech').addEventListener('click', () => setView('findings'));
  $('#btn-ov-findings').addEventListener('click', () => setView('findings'));
  $('#btn-ov-art').addEventListener('click', () => setView('artifacts'));
  $('#custody-pill').addEventListener('click', () => setView('custody'));
  $('#btn-cmd').addEventListener('click', openCmdPalette);
  $('#btn-cmd-rail').addEventListener('click', openCmdPalette);

  for (const [id, fn] of [['dlg-register', registerEvidence], ['dlg-analyze', startAnalysis]]) {
    const d = $('#' + id);
    d.addEventListener('close', () => { const ok = d.returnValue === 'ok'; d.returnValue = ''; if (ok) fn(); });
    d.addEventListener('click', (e) => { if (e.target === d) d.close(); });
  }
  const cmdDlg = $('#dlg-cmd');
  cmdDlg.addEventListener('click', (e) => { if (e.target === cmdDlg) cmdDlg.close(); });
  $('#cmd-input').addEventListener('input', (e) => renderCmdList(e.target.value));
  $('#cmd-input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { const first = $('#cmd-list .cmd-item'); if (first) first.click(); }
  });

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
  const tlReload = () => { S.story.tl.offset = 0; clearTimeout(tlTimer); tlTimer = setTimeout(renderTimelineTab, 320); };
  $('#tl-search').addEventListener('input', (e) => { S.story.tl.q = e.target.value; tlReload(); });
  $('#tl-start').addEventListener('change', (e) => { S.story.tl.start = e.target.value; S.story.tl.offset = 0; renderTimelineTab(); });
  $('#tl-end').addEventListener('change', (e) => { S.story.tl.end = e.target.value; S.story.tl.offset = 0; renderTimelineTab(); });
  $('#tl-flagged').addEventListener('click', () => { S.story.tl.flagged = !S.story.tl.flagged; S.story.tl.offset = 0; renderTimelineTab(); });

  $('#find-search').addEventListener('input', (e) => { S.fq = e.target.value; drawFindings(); });
  $('#sig-search').addEventListener('input', (e) => { S.sigQ = e.target.value; renderSignalsTab(); });
  $('#type-search').addEventListener('input', (e) => { S.art.typeQ = e.target.value; renderTypeList(); });
  $('#cu-search').addEventListener('input', (e) => { S.custodyQ = e.target.value; renderCustody(); });

  let artTimer = 0;
  $('#art-search').addEventListener('input', (e) => { S.art.q = e.target.value; S.art.offset = 0; clearTimeout(artTimer); artTimer = setTimeout(loadArtifactPage, 320); });
  $('#art-cols').addEventListener('click', (e) => { e.stopPropagation(); openColumnPicker(e.currentTarget); });
  $('#art-labels').addEventListener('click', () => { S.art.friendly = !S.art.friendly; renderArtifacts(); });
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
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); openCmdPalette(); return; }
    if (e.ctrlKey || e.metaKey || e.altKey || /^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement.tagName) || document.querySelector('dialog[open]')) return;
    const i = '1234567'.indexOf(e.key);
    if (i >= 0) setView(VIEWS[i]);
    else if (e.key === '/') {
      const box = { findings: S.findTab === 'sigs' ? '#sig-search' : '#find-search', graph: '#g-search', story: S.story.tab === 'time' ? '#tl-search' : null, artifacts: '#art-search', custody: '#cu-search' }[S.view];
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
    if (S.meta && S.meta.name) {
      try {
        const failures = await api(`/case/${encodeURIComponent(S.meta.name)}/failures`);
        if (failures && failures.length) {
          const msgs = failures.map((f) => `${f.extractor}: ${f.error}`).join('; ');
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
