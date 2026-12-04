import os, io, json, hashlib, sqlite3, uuid, statistics
from datetime import datetime, timezone
from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for, flash, send_file, jsonify, send_from_directory
from werkzeug.utils import secure_filename
from PIL import Image, ImageChops, ImageEnhance, ExifTags
import numpy as np
import fitz
from docx import Document
from sklearn.ensemble import IsolationForest
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image as RLImage
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet

BASE = Path(__file__).resolve().parent
UPLOAD_DIR = BASE / 'uploads'; REPORT_DIR = BASE / 'reports'; DB_PATH = BASE / 'evidence.db'
UPLOAD_DIR.mkdir(exist_ok=True); REPORT_DIR.mkdir(exist_ok=True)
ALLOWED = {'pdf','docx','png','jpg','jpeg'}
app = Flask(__name__); app.secret_key = os.environ.get('SECRET_KEY','local-forensics-development-key')
app.config['MAX_CONTENT_LENGTH'] = 20 * 1024 * 1024

# This version uses transparent, deterministic checks rather than a synthetic-trained
# model. A real ML classifier should only be added after collecting a representative
# labelled dataset and validating it independently.


def db():
    con=sqlite3.connect(DB_PATH); con.row_factory=sqlite3.Row
    con.execute('''CREATE TABLE IF NOT EXISTS evidence (id TEXT PRIMARY KEY, filename TEXT, file_type TEXT, sha256 TEXT, uploaded_at TEXT, risk_score INTEGER, risk_level TEXT, findings TEXT, features TEXT, stored_name TEXT)''')
    # Add new columns without deleting or resetting existing evidence history.
    columns={r[1] for r in con.execute('PRAGMA table_info(evidence)').fetchall()}
    additions=[('review_alerts',"TEXT NOT NULL DEFAULT '[]'"),('severity_score','INTEGER NOT NULL DEFAULT 0'),('severity_level',"TEXT NOT NULL DEFAULT 'Unclassified'"),('case_category',"TEXT NOT NULL DEFAULT 'General document'"),('authenticity_score','INTEGER NOT NULL DEFAULT 0'),('authenticity_level',"TEXT NOT NULL DEFAULT 'Low'")]
    for name, definition in additions:
        if name not in columns: con.execute(f'ALTER TABLE evidence ADD COLUMN {name} {definition}')
    con.commit(); return con

def sha256_file(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
    return h.hexdigest()

def safe_float(v):
    try: return float(v)
    except: return 0.0

def analyze_image(path, findings):
    im=Image.open(path); im.verify(); im=Image.open(path).convert('RGB')
    w,h=im.size; findings.append(f'Image dimensions: {w} × {h} pixels.')
    meta=Image.open(path).getexif(); meta_anomaly=0.05
    if not meta:
        findings.append('No EXIF metadata was found. This is common after messaging-app or web processing and is not proof of manipulation.')
        meta_anomaly=0.18
    else:
        findings.append(f'EXIF metadata contains {len(meta)} tag(s).')
        for k,v in meta.items():
            tag=ExifTags.TAGS.get(k,str(k))
            if tag in ('Software','DateTime','DateTimeOriginal','Make','Model'):
                findings.append(f'EXIF {tag}: {str(v)[:120]}')
        if  software := next((str(v).lower() for k,v in meta.items() if ExifTags.TAGS.get(k)=='Software'), ''):
            if any(x in software for x in ['photoshop','gimp','lightroom','affinity']):
                findings.append('Editing software is recorded in EXIF metadata. Legitimate editing is possible; verify the source and editing history.')
                meta_anomaly=0.48
    # Error Level Analysis approximation: recompress JPEG and compare pixel differences.
    ela_signal=0.08
    preview=None
    if path.suffix.lower() in ('.jpg','.jpeg'):
        buf=io.BytesIO(); im.save(buf,format='JPEG',quality=90); buf.seek(0)
        recompressed=Image.open(buf).convert('RGB')
        diff=ImageChops.difference(im,recompressed)
        extrema=diff.getextrema(); mean_diff=sum((a+b)/2 for a,b in extrema)/3
        ela_signal=min(1.0, mean_diff/35)
        amplified=ImageEnhance.Brightness(diff).enhance(4)
        preview=UPLOAD_DIR / (path.stem+'_ela.jpg'); amplified.save(preview,quality=88)
        findings.append(f'ELA recompression difference score: {mean_diff:.2f}. Uneven compression can be a review clue, but image content and export history affect this result.')
    else:
        findings.append('ELA preview is available for JPEG images only; image dimensions and metadata were inspected.')
    return {'metadata':meta_anomaly,'image':ela_signal,'structure':0.04,'text':0.05}, {'width':w,'height':h,'ela_file':preview.name if preview and preview.exists() else None}

def parse_pdf_date(value):
    """Parse common PDF date strings (D:YYYYMMDDHHmmSSOHH'mm')."""
    if not value:
        return None
    value = str(value).strip()
    if value.startswith('D:'):
        value = value[2:]
    digits = ''.join(ch for ch in value[:14] if ch.isdigit())
    for fmt, length in [('%Y%m%d%H%M%S',14),('%Y%m%d%H%M',12),('%Y%m%d',8)]:
        if len(digits) >= length:
            try:
                return datetime.strptime(digits[:length], fmt)
            except ValueError:
                pass
    return None


def add_content_findings(text, findings):
    """Transparent text-quality and consistency checks; findings are review leads only."""
    import re
    from collections import Counter
    clean = (text or '').replace('\x00', ' ')
    normalized = re.sub(r'\s+', ' ', clean).strip()
    lines = [re.sub(r'\s+', ' ', x).strip() for x in clean.splitlines()]
    lines = [x for x in lines if len(x) >= 35]
    repeated = [line for line, count in Counter(lines).items() if count >= 3]
    if repeated:
        findings.append(f'CONTENT REVIEW · Repeated text: {len(repeated)} substantial line(s) occur at least three times. Repeated headers/footers are common; check whether body text is duplicated.')
    else:
        findings.append('CONTENT CHECK · No substantial line repeated three or more times was detected.')

    placeholders = re.findall(r'\b(?:lorem ipsum|insert\s+(?:name|date|text|here)|\[\s*(?:name|date|signature|insert).*?\])\b', normalized, flags=re.I)
    if placeholders:
        findings.append(f'CONTENT REVIEW · {len(placeholders)} template-style placeholder(s) detected. Confirm whether these are expected in this document type.')

    date_strings = re.findall(r'\b(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}-\d{2}-\d{2})\b', normalized)
    parsed_dates=[]
    for value in date_strings:
        for fmt in ('%d/%m/%Y','%d-%m-%Y','%m/%d/%Y','%m-%d-%Y','%Y-%m-%d','%d/%m/%y','%m/%d/%y'):
            try:
                parsed_dates.append((value, datetime.strptime(value,fmt)))
                break
            except ValueError:
                continue
    if len(parsed_dates) >= 2:
        distinct = sorted({d.date() for _,d in parsed_dates})
        if len(distinct) > 1:
            findings.append(f'CONTENT CONTEXT · {len(distinct)} distinct calendar dates appear in extracted text. This is not inherently inconsistent; compare them with the document timeline and date format.')

    urls = re.findall(r'https?://[^\s)<>]+', normalized, flags=re.I)
    emails = re.findall(r'\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b', normalized, flags=re.I)
    if urls or emails:
        findings.append(f'CONTENT INVENTORY · Found {len(urls)} URL(s) and {len(emails)} email address(es). Verify relevant destinations and identities independently; presence alone is not suspicious.')
    else:
        findings.append('CONTENT INVENTORY · No URL or email address was detected in extracted text.')

    if len(normalized) < 80:
        findings.append('CONTENT LIMITATION · Very little text was available for content checks. Scanned pages, images, and handwriting may not be represented because OCR is not enabled.')
    else:
        findings.append(f'CONTENT CHECK · Reviewed {len(normalized):,} normalized extracted characters using offline pattern checks. No semantic fact-checking or OCR was performed.')


def add_metadata_time_findings(created, modified, findings):
    c=parse_pdf_date(created); m=parse_pdf_date(modified)
    if c and m:
        delta=(m-c).total_seconds()
        if delta < 0:
            findings.append('METADATA REVIEW · Modification timestamp is earlier than creation timestamp. Check timezone handling and the originating software; metadata can be edited or rewritten.')
        elif delta > 10*365*24*3600:
            findings.append('METADATA REVIEW · Creation and modification timestamps are more than ten years apart. Confirm that this is expected for the document history.')
        else:
            findings.append(f'METADATA CHECK · Creation-to-modification interval is approximately {int(delta//86400)} day(s).')
    elif created or modified:
        findings.append('METADATA LIMITATION · A timestamp was present but could not be reliably parsed; inspect it in a trusted PDF tool.')


def build_review_alerts(findings, attachment_inventory=None):
    """Build deduplicated, actionable alerts from observed indicators.

    An attachment is represented once using its inventory record. Generic
    attachment warnings and filename-extension warnings are folded into that
    record so the queue does not repeat the same underlying observation.
    """
    alerts=[]
    attachments=attachment_inventory or []
    has_attachment_inventory=bool(attachments)

    for item in findings:
        upper=item.upper()
        is_attachment=('ATTACHMENT' in upper or 'EMBEDDED FILE' in upper)
        # Detailed attachment inventory below supersedes generic attachment
        # warnings and the separate no-extension warning for the same item.
        if is_attachment and has_attachment_inventory:
            continue
        if 'STRUCTURE REVIEW' in upper or 'METADATA REVIEW' in upper or 'CONTENT REVIEW' in upper:
            priority='Review'
        elif 'LIMITATION' in upper:
            priority='Information'
        else:
            continue

        if is_attachment:
            category='Embedded attachment'
            recommendation='Verify that the attachment is expected. Preserve the original bytes and hash, compare the hash with a trusted source if available, and inspect only in an isolated, non-executing workflow.'
        elif 'TIMESTAMP' in upper or 'CREATION' in upper or 'MODIFICATION' in upper:
            category='Metadata'
            recommendation='Compare the recorded values with the source system, original copy, timezone settings, and chain-of-custody records.'
        elif 'REPEATED TEXT' in upper or 'PLACEHOLDER' in upper:
            category='Document content'
            recommendation='Inspect the cited text in context and compare it with an independently obtained copy.'
        elif 'ANNOTATION' in upper:
            category='PDF annotations'
            recommendation='Review each annotation, stamp, comment, and markup in a trusted PDF viewer.'
        elif 'PAGE' in upper or 'SELECTABLE TEXT' in upper:
            category='PDF structure'
            recommendation='Render and inspect the affected pages; OCR is not performed by this version.'
        else:
            category='General review'
            recommendation='Compare this observation with the original source and supporting records.'
        alerts.append({'category':category,'priority':priority,'observation':item,'recommendation':recommendation})

    for attachment in attachments:
        name=attachment.get('display_name') or 'Unnamed attachment'
        declared=attachment.get('declared_filename') or name
        extension=Path(declared).suffix or 'none'
        detail=(f"Embedded file '{name}' · declared filename: '{declared}' · "
                f"extension: {extension} · {attachment.get('size_bytes', 0):,} bytes · "
                f"type check: {attachment.get('detected_type', 'Unknown type')} · "
                f"SHA-256: {attachment.get('sha256', 'unavailable')}. "
                "File-signature identification is preliminary and does not fully validate the format.")
        alerts.append({
            'category':'Embedded attachment',
            'priority':'Review',
            'observation':detail,
            'recommendation':'Confirm that this attachment is expected. Preserve its original bytes and hash; compare against a trusted reference where available. Do not execute it; use an isolated, non-executing inspection workflow.'
        })
    return alerts


def identify_embedded_type(data):
    """Best-effort signature check; does not execute or fully validate a file."""
    if data.startswith(b"%PDF-"): return 'PDF signature'
    if data.startswith(b"\x89PNG\r\n\x1a\n"): return 'PNG signature'
    if data.startswith(b"\xff\xd8\xff"): return 'JPEG signature'
    if data.startswith(b"PK\x03\x04"): return 'ZIP/Office container signature'
    if data.startswith((b"GIF87a", b"GIF89a")): return 'GIF signature'
    sample=data[:512].lstrip()
    if sample.startswith((b'{', b'[')):
        try:
            json.loads(data.decode('utf-8'))
            return 'JSON text (parsed successfully)'
        except Exception: pass
    if b"\x00" not in data[:512]: return 'Text-like or unknown data'
    return 'Unknown binary data'


def inventory_pdf_attachments(doc, findings):
    """Read embedded bytes only to inventory/hash them. Never extract to disk or execute."""
    inventory=[]
    try:
        names=doc.embfile_names()
    except Exception as exc:
        findings.append(f'ATTACHMENT INVENTORY LIMITATION · Could not enumerate embedded files ({type(exc).__name__}).')
        return inventory
    for index, name in enumerate(names, start=1):
        try:
            info=doc.embfile_info(name) or {}
            raw=doc.embfile_get(name)
            safe_name=Path(str(name)).name or f'embedded_file_{index}'
            digest=hashlib.sha256(raw).hexdigest()
            item={'display_name':safe_name[:180], 'size_bytes':len(raw), 'sha256':digest,
                  'declared_filename':str(info.get('filename') or safe_name)[:180],
                  'description':str(info.get('desc') or '')[:180],
                  'detected_type':identify_embedded_type(raw),
                  'modification_date':str(info.get('modDate') or '')[:80],
                  'creation_date':str(info.get('creationDate') or '')[:80]}
            inventory.append(item)
            findings.append(f"ATTACHMENT INVENTORY · {item['display_name']} · {len(raw):,} bytes · {item['detected_type']} · SHA-256 {digest}.")
            ext=Path(safe_name).suffix.lower()
            risky={'.exe','.dll','.bat','.cmd','.ps1','.vbs','.js','.scr','.com','.msi','.jar','.hta'}
            if ext in risky:
                findings.append(f"STRUCTURE REVIEW · Embedded attachment '{safe_name}' has an executable/script-like extension ({ext}). Do not open or execute it; verify through an approved isolated process.")
            elif not ext:
                findings.append(f"STRUCTURE REVIEW · Embedded attachment '{safe_name}' has no filename extension. Determine its true type using a safe file-inspection process.")
        except Exception as exc:
            findings.append(f'ATTACHMENT INVENTORY LIMITATION · Attachment {index} could not be read for hashing ({type(exc).__name__}).')
    return inventory


def analyze_pdf(path, findings):
    doc=fitz.open(path); md=doc.metadata or {}; text='\n'.join(p.get_text() for p in doc)
    findings.append(f'PDF contains {len(doc)} page(s) and {len(text)} extracted text character(s).')
    meta_anomaly=0.08; struct=0.05; text_proxy=0.05
    for key in ('author','creator','producer','creationDate','modDate','title'):
        val=md.get(key)
        if val: findings.append(f'PDF {key}: {str(val)[:160]}')
    add_metadata_time_findings(md.get('creationDate'), md.get('modDate'), findings)
    if md.get('author') and len(str(md.get('author')).strip()) < 2:
        findings.append('METADATA REVIEW · Author field is unusually short; verify against the source record.')
    if not md.get('creationDate') or not md.get('modDate'):
        findings.append('Creation or modification timestamp is missing. Some PDF generators omit these fields.'); meta_anomaly=0.30
    if md.get('creator') and md.get('producer') and md['creator'] != md['producer']:
        findings.append('Creator and producer fields differ. This can be normal in document workflows; compare with the source system.'); meta_anomaly=max(meta_anomaly,0.55)
    # Count embedded images and fonts; unusual structure is a lead, not proof.
    image_count=sum(len(p.get_images(full=True)) for p in doc)
    findings.append(f'Embedded image instances: {image_count}.')
    annotation_count=sum(len(list(p.annots() or [])) for p in doc)
    link_count=sum(len(p.get_links()) for p in doc)
    try: attachment_count=len(doc.embfile_names())
    except Exception: attachment_count=0
    findings.append(f'PDF structure inventory: {annotation_count} annotation(s), {link_count} link(s), {attachment_count} embedded attachment(s).')
    attachment_inventory=inventory_pdf_attachments(doc, findings)
    # Record signature widgets as an inventory only; cryptographic validation is not performed.
    signature_widgets=0
    for page in doc:
        try:
            for widget in page.widgets() or []:
                if getattr(widget, 'field_type_string', '') == 'Signature': signature_widgets += 1
        except Exception: pass
    findings.append(f'PDF signature-field inventory: {signature_widgets} signature field(s) detected. This does not validate a digital signature.')
    trailer_id=doc.xref_get_key(-1, 'ID')
    if trailer_id and trailer_id[0] == 'array': findings.append('PDF identifier inventory: trailer ID is present; it is not a trusted authenticity proof.')
    else: findings.append('PDF identifier inventory: no trailer ID was detected.')
    if annotation_count:
        findings.append('STRUCTURE REVIEW · PDF annotations are present. Review comments, stamps, and markups because they may contain legitimate edits or review history.')
    if attachment_count:
        findings.append('STRUCTURE REVIEW · Embedded files are present. Inspect each attachment safely and record its hash before opening.')
    page_lengths=[len(p.get_text().strip()) for p in doc]
    page_sizes=[f'{p.rect.width:.0f}×{p.rect.height:.0f} pt (rotation {p.rotation}°)' for p in doc]
    findings.append('PDF page geometry: ' + '; '.join(page_sizes[:12]) + (f'; and {len(page_sizes)-12} more page(s)' if len(page_sizes)>12 else '') + '.')
    if len(page_lengths)>1 and max(page_lengths)>0 and min(page_lengths)==0:
        findings.append('STRUCTURE REVIEW · At least one page has no selectable text while another page does. This may indicate mixed scanned and text pages; inspect the rendered pages.')
    try:
        fonts=sum(len(p.get_fonts(full=True)) for p in doc)
        findings.append(f'Font resource instances: {fonts}.')
        if fonts > max(20, len(doc)*12): struct=0.30; findings.append('High number of font resources for this page count; inspect document-generation history.')
    except Exception: pass
    if not text.strip(): text_proxy=0.40; findings.append('No selectable text was extracted; the PDF may be scanned or image-only.')
    elif len(text.strip()) < 30: text_proxy=0.35; findings.append('Very little selectable text was extracted; manually inspect the rendered pages.')
    doc.close()
    return {'metadata':meta_anomaly,'image':0.03,'structure':struct,'text':text_proxy}, {'pages':len(page_lengths),'characters':len(text),'ela_file':None,'attachments':attachment_inventory,'signature_fields':signature_widgets}

def analyze_docx(path, findings):
    d=Document(path); props=d.core_properties
    paragraphs='\n'.join(p.text for p in d.paragraphs)
    findings.append(f'DOCX contains {len(d.paragraphs)} paragraph(s), {len(d.tables)} table(s), and {len(paragraphs)} paragraph-text characters.')
    meta=0.07; struct=0.06; textp=0.05
    for key in ('author','last_modified_by','created','modified','title','subject'):
        value=getattr(props,key,None)
        if value: findings.append(f'DOCX {key}: {str(value)[:140]}')
    if not props.created or not props.modified:
        meta=0.20; findings.append('DOCX creation or modification metadata is missing.')
    elif props.modified < props.created:
        meta=0.45; findings.append('METADATA REVIEW · DOCX modification timestamp is earlier than creation timestamp. Verify system clocks and document history.')
    else:
        findings.append(f'METADATA CHECK · DOCX creation-to-modification interval: {(props.modified-props.created).days} day(s).')
    # Count run-level font changes as a coarse formatting-complexity indicator.
    runs=[r for p in d.paragraphs for r in p.runs]
    fonts={r.font.name for r in runs if r.font.name}
    if len(fonts)>5: struct=0.22; findings.append(f'Multiple font families detected ({len(fonts)}); this may be intentional formatting.')
    if len(paragraphs.strip())<30: textp=0.18; findings.append('Very little paragraph text was extracted; inspect tables, images, and the original file.')
    return {'metadata':meta,'image':0.03,'structure':struct,'text':textp}, {'paragraphs':len(d.paragraphs),'tables':len(d.tables),'characters':len(paragraphs),'ela_file':None}

def calculate_authenticity_risk(features):
    """Transparent weighted triage score; not a probability of forgery."""
    weights={'metadata':30, 'image':25, 'structure':25, 'text':20}
    score=int(round(sum(min(1.0,max(0.0,float(features.get(k,0))))*w for k,w in weights.items())))
    level='Low' if score < 25 else ('Moderate' if score < 55 else 'High')
    review_flag = score >= 40
    return score,level,review_flag,None


def classify_case_content(text):
    """Offline rule-based subject classifier. It does not decide guilt or verify allegations."""
    import re
    t=' '.join((text or '').lower().split())
    groups=[
        ('Murder / suspected homicide',95,[r'\bmurder\b',r'\bhomicide\b',r'\bmanslaughter\b',r'\bsuspected killing\b',r'\bbody recovered\b']),
        ('Sexual assault / abuse',90,[r'\bsexual assault\b',r'\brape\b',r'\bsexual abuse\b']),
        ('Serious physical assault',78,[r'\bgrievous hurt\b',r'\bassault\b',r'\bstabbing\b',r'\bviolent attack\b']),
        ('Robbery / theft',58,[r'\brobbery\b',r'\bburglary\b',r'\btheft\b',r'\bstolen property\b']),
        ('Financial / document fraud',62,[r'\bforgery\b',r'\bfraud\b',r'\bfake invoice\b',r'\bcounterfeit\b',r'\bidentity theft\b']),
        ('Accident / injury',48,[r'\broad accident\b',r'\btraffic collision\b',r'\bindustrial accident\b',r'\baccidental injury\b']),
    ]
    for category, score, patterns in groups:
        if any(re.search(pattern,t) for pattern in patterns):
            return category,score
    return 'General document',5


def extract_document_text(path, ext):
    try:
        if ext=='pdf':
            with fitz.open(path) as doc: return '\n'.join(page.get_text() for page in doc)
        if ext=='docx':
            d=Document(path)
            parts=[p.text for p in d.paragraphs]
            for table in d.tables:
                for row in table.rows:
                    parts.extend(cell.text for cell in row.cells)
            return '\n'.join(parts)
    except Exception:
        return ''
    return ''

def create_report(row, output_path):
    styles=getSampleStyleSheet(); story=[Paragraph('Digital Evidence Analysis Report',styles['Title']),Spacer(1,10)]
    story.append(Paragraph('Preliminary automated triage — not a certification of authenticity.',styles['Italic']))
    story.append(Spacer(1,12))
    data=[['Evidence ID',row['id']],['File name',row['filename']],['File type',row['file_type']],['SHA-256',row['sha256']],['Uploaded (UTC)',row['uploaded_at']],['Case category',row['case_category']],['Case severity',f"{row['severity_score']}/100 ({row['severity_level']})"],['Authenticity risk',f"{row['authenticity_score']}/100 ({row['authenticity_level']})"]]
    t=Table(data,colWidths=[115,390]); t.setStyle(TableStyle([('BACKGROUND',(0,0),(0,-1),colors.HexColor('#e9eef7')),('GRID',(0,0),(-1,-1),.4,colors.grey),('VALIGN',(0,0),(-1,-1),'TOP'),('FONTSIZE',(0,0),(-1,-1),8),('WORDWRAP',(0,0),(-1,-1),True)])); story.extend([t,Spacer(1,16),Paragraph('Findings',styles['Heading2'])])
    for item in json.loads(row['findings']): story.append(Paragraph('• '+item.replace('&','&amp;'),styles['BodyText']))
    alerts=json.loads(row['review_alerts'] or '[]') if 'review_alerts' in row.keys() else []
    manual_review_required=any(a.get('priority') == 'Review' for a in alerts)
    story += [Paragraph('Manual review status',styles['Heading2']), Paragraph('REVIEW REQUIRED — one or more observations need human verification.' if manual_review_required else 'No specific manual-review alert was generated by the configured checks. This does not guarantee authenticity.',styles['BodyText']), Spacer(1,8)]
    if alerts:
        story += [Spacer(1,12),Paragraph('Review alerts and recommended checks',styles['Heading2'])]
        for alert in alerts:
            story.append(Paragraph(f"<b>{alert['priority']} · {alert['category']}</b><br/>{alert['observation']}<br/><i>Recommended check: {alert['recommendation']}</i>",styles['BodyText']))
    story += [Spacer(1,12),Paragraph('Interpretation and limitations',styles['Heading2']),Paragraph('Case severity is a rule-based classification of the document topic and is not a finding of guilt. Authenticity risk is a deterministic triage score based on observable metadata, image, structural and text indicators; it is not a probability of forgery. The review flag is generated by transparent rule-based thresholds, not a trained or validated forensic AI model. Text checks are pattern-based; OCR, semantic fact-checking, external identity verification, and cryptographic signature validation are not included. Preserve originals, document chain of custody, and corroborate all findings.',styles['BodyText'])]
    SimpleDocTemplate(str(output_path),pagesize=A4,rightMargin=42,leftMargin=42,topMargin=42,bottomMargin=42).build(story)

@app.route('/')
def index():
    con=db(); rows=con.execute('SELECT * FROM evidence ORDER BY uploaded_at DESC LIMIT 6').fetchall(); stats=con.execute('SELECT COUNT(*) total, SUM(CASE WHEN risk_level="High" THEN 1 ELSE 0 END) high FROM evidence').fetchone(); con.close()
    return render_template('index.html',recent=rows,total=stats['total'] or 0,high=stats['high'] or 0)

@app.route('/analyze',methods=['POST'])
def analyze():
    file=request.files.get('file')
    if not file or not file.filename: flash('Choose a file to analyze.','error'); return redirect(url_for('index'))
    original=secure_filename(file.filename); ext=original.rsplit('.',1)[-1].lower() if '.' in original else ''
    if ext not in ALLOWED: flash('Unsupported file. Upload PDF, DOCX, PNG, JPG or JPEG.','error'); return redirect(url_for('index'))
    evidence_id=str(uuid.uuid4())[:8].upper(); stored=f'{evidence_id}_{original}'; path=UPLOAD_DIR/stored; file.save(path)
    findings=[f'File size: {path.stat().st_size:,} bytes.', 'SHA-256 fingerprint generated for this exact uploaded file.']
    try:
        if ext in ('jpg','jpeg','png'): features,extra=analyze_image(path,findings)
        elif ext=='pdf': features,extra=analyze_pdf(path,findings)
        else: features,extra=analyze_docx(path,findings)
        content=extract_document_text(path,ext)
        if ext in ('pdf','docx'):
            add_content_findings(content, findings)
        else:
            findings.append('CONTENT LIMITATION · OCR is not enabled for image files; only image dimensions, EXIF metadata, and JPEG recompression signals were inspected.')
        category,severity=classify_case_content(content)
        severity_level='Critical' if severity>=90 else ('High' if severity>=70 else ('Moderate' if severity>=40 else 'Low'))
        authenticity,auth_level,anomaly,raw=calculate_authenticity_risk(features)
        findings.append(f'Case-content classification: {category} (severity {severity}/100). This describes the document topic, not a verified event or finding of guilt.')
        findings.append(f'Document authenticity risk: {authenticity}/100 ({auth_level}), calculated from observable file indicators.')
        findings.append('HEURISTIC REVIEW FLAG · Combined indicator score reached the review threshold (40/100). This is a transparent rule-based flag, not a trained AI prediction.' if anomaly else 'HEURISTIC REVIEW FLAG · Combined indicator score is below the review threshold (40/100). Manual review may still be necessary.')
        review_alerts=build_review_alerts(findings, extra.get('attachments', []))
        row={'id':evidence_id,'filename':original,'file_type':ext.upper(),'sha256':sha256_file(path),'uploaded_at':datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S'),'risk_score':authenticity,'risk_level':auth_level,'authenticity_score':authenticity,'authenticity_level':auth_level,'severity_score':severity,'severity_level':severity_level,'case_category':category,'findings':json.dumps(findings),'features':json.dumps(features),'review_alerts':json.dumps(review_alerts),'stored_name':stored}
        con=db(); con.execute('INSERT INTO evidence (id,filename,file_type,sha256,uploaded_at,risk_score,risk_level,findings,features,stored_name,severity_score,severity_level,case_category,authenticity_score,authenticity_level,review_alerts) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',(row['id'],row['filename'],row['file_type'],row['sha256'],row['uploaded_at'],authenticity,auth_level,row['findings'],row['features'],stored,severity,severity_level,category,authenticity,auth_level,row['review_alerts'])); con.commit(); con.close()
        review_count=sum(1 for a in review_alerts if a.get('priority') == 'Review')
        review_required=review_count > 0
        return render_template('result.html',row=row,findings=findings,features=features,extra=extra,anomaly=anomaly,review_alerts=review_alerts,review_count=review_count,review_required=review_required)
    except Exception as e:
        path.unlink(missing_ok=True); flash(f'Could not analyze this file: {str(e)[:220]}','error'); return redirect(url_for('index'))

@app.route('/uploads/<path:filename>')
def uploaded_file(filename):
    return send_from_directory(UPLOAD_DIR, filename)

@app.route('/history')
def history():
    con=db(); rows=con.execute('SELECT * FROM evidence ORDER BY uploaded_at DESC').fetchall(); con.close(); return render_template('history.html',rows=rows)

@app.route('/report/<evidence_id>')
def report(evidence_id):
    con=db(); row=con.execute('SELECT * FROM evidence WHERE id=?',(evidence_id,)).fetchone(); con.close()
    if not row: flash('Evidence record not found.','error'); return redirect(url_for('history'))
    path=REPORT_DIR/f'{evidence_id}_report.pdf'; create_report(row,path)
    return send_file(path,as_attachment=True,download_name=f'{evidence_id}_forensic_report.pdf')

@app.route('/evidence/<evidence_id>')
def evidence(evidence_id):
    con=db(); row=con.execute('SELECT * FROM evidence WHERE id=?',(evidence_id,)).fetchone(); con.close()
    if not row: return ('Evidence not found',404)
    return render_template('evidence.html',row=row,findings=json.loads(row['findings']),features=json.loads(row['features']))

@app.route('/api/stats')
def api_stats():
    con=db(); rows=con.execute('SELECT risk_level,COUNT(*) n FROM evidence GROUP BY risk_level').fetchall(); con.close(); return jsonify({r['risk_level']:r['n'] for r in rows})

if __name__=='__main__':
    db().close(); app.run(host='127.0.0.1',port=5000,debug=False)
