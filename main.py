import hashlib, hmac, json, os, random, re, secrets, time
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse, quote
from fastapi import FastAPI, APIRouter, Request, HTTPException, Depends
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from jinja2 import Environment, DictLoader
from sqlalchemy import create_engine, ForeignKey, UniqueConstraint, select, update, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, Session
from sqlalchemy.exc import IntegrityError
from starlette.middleware.sessions import SessionMiddleware

DB = os.getenv("DATABASE_URL", "sqlite:///lootforge.db").replace("postgres://", "postgresql://").replace("postgresql://", "postgresql+psycopg://")
SECRET = os.environ["SECRET_KEY"]
POSTBACK_SECRET = os.environ["POSTBACK_SECRET"].encode()
SHARE = int(os.getenv("PUBLISHER_SHARE_PERCENT", "70"))
engine = create_engine(DB, pool_pre_ping=True)

class Base(DeclarativeBase): pass
def pk(): return mapped_column(primary_key=True)
class Admin(Base):
    __tablename__ = "admin_users"
    id: Mapped[int] = pk(); username: Mapped[str] = mapped_column(unique=True)
    password: Mapped[str]; must_change: Mapped[bool] = mapped_column(default=True)
class Ad(Base):
    __tablename__ = "advertisements"
    id: Mapped[int] = pk(); title: Mapped[str]; description: Mapped[str]; url: Mapped[str]
    offer_id: Mapped[str] = mapped_column(unique=True); seconds: Mapped[int]; active: Mapped[bool] = mapped_column(default=False)
class Link(Base):
    __tablename__ = "links"
    id: Mapped[int] = pk(); name: Mapped[str]; slug: Mapped[str] = mapped_column(unique=True); target: Mapped[str]; required: Mapped[int]
class Visit(Base):
    __tablename__ = "monetization_sessions"
    __table_args__ = (UniqueConstraint("link_id", "visitor"),)
    id: Mapped[str] = mapped_column(primary_key=True); link_id: Mapped[int] = mapped_column(ForeignKey("links.id"))
    visitor: Mapped[str]; ad_ids: Mapped[str]
class Completion(Base):
    __tablename__ = "advertisement_completions"
    __table_args__ = (UniqueConstraint("session_id", "ad_id"),)
    id: Mapped[int] = pk(); transaction_id: Mapped[str] = mapped_column(unique=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("monetization_sessions.id")); ad_id: Mapped[int] = mapped_column(ForeignKey("advertisements.id"))
class Ledger(Base):
    __tablename__ = "revenue_ledger"
    id: Mapped[int] = pk(); completion_id: Mapped[int] = mapped_column(ForeignKey("advertisement_completions.id"), unique=True)
    gross_micros: Mapped[int]; publisher_micros: Mapped[int]
class Token(Base):
    __tablename__ = "unlock_tokens"
    hash: Mapped[str] = mapped_column(primary_key=True); session_id: Mapped[str] = mapped_column(ForeignKey("monetization_sessions.id"))
    expires: Mapped[int]; used: Mapped[bool] = mapped_column(default=False)

# 기존 DB를 깨지 않도록 새 정보는 새 테이블에 저장
class AdMeta(Base):
    __tablename__ = "ad_meta"
    ad_id: Mapped[int] = mapped_column(ForeignKey("advertisements.id"), primary_key=True)
    countries: Mapped[str] = mapped_column(default=""); devices: Mapped[str] = mapped_column(default="")
    image: Mapped[bytes | None]; image_type: Mapped[str | None]; deleted: Mapped[bool] = mapped_column(default=False)
class LinkRule(Base):
    __tablename__ = "link_rules"
    link_id: Mapped[int] = mapped_column(ForeignKey("links.id"), primary_key=True)
    countries: Mapped[str] = mapped_column(default=""); devices: Mapped[str] = mapped_column(default="")
class CompletionTime(Base):
    __tablename__ = "completion_times"
    completion_id: Mapped[int] = mapped_column(ForeignKey("advertisement_completions.id"), primary_key=True); ts: Mapped[int]

# ===== 우회 방지 =====
class AdClick(Base):
    __tablename__ = "ad_clicks"
    session_id: Mapped[str] = mapped_column(ForeignKey("monetization_sessions.id"), primary_key=True)
    ad_id: Mapped[int] = mapped_column(ForeignKey("advertisements.id"), primary_key=True); ts: Mapped[int]
class VisitGuard(Base):
    __tablename__ = "visit_guards"
    session_id: Mapped[str] = mapped_column(ForeignKey("monetization_sessions.id"), primary_key=True); ua_hash: Mapped[str]
MIN_SECONDS = int(os.getenv("MIN_AD_SECONDS", "10"))  # 클릭 후 이 시간보다 빠른 완료는 거절
FAIL_MSG = "Please complete all tasks."  # 기본(영어) 문구. 실제 응답은 접속 언어로 L_of(...)["need_all"] 사용
hits: dict[str, list[float]] = {}

class ViewProgress(Base):
    __tablename__ = "view_progress"
    session_id: Mapped[str] = mapped_column(ForeignKey("monetization_sessions.id"), primary_key=True)
    ad_id: Mapped[int] = mapped_column(ForeignKey("advertisements.id"), primary_key=True)
    last: Mapped[float]; seconds: Mapped[float]
class ApiKey(Base):  # 링크 API 전용 키 (POST/GET /api/v1/links)
    __tablename__ = "api_keys"
    user_id: Mapped[int] = mapped_column(primary_key=True); hash: Mapped[str] = mapped_column(unique=True)
class AntiBypassKey(Base):  # 안티 바이패스 API 전용 키 (POST /api/v1/verify). 링크 API 키와는 완전히 다른 키
    __tablename__ = "antibypass_keys"
    user_id: Mapped[int] = mapped_column(primary_key=True); hash: Mapped[str] = mapped_column(unique=True)
class PassToken(Base):
    __tablename__ = "pass_tokens"
    hash: Mapped[str] = mapped_column(primary_key=True); user_id: Mapped[int]; link_id: Mapped[int]
    expires: Mapped[int]; used: Mapped[bool] = mapped_column(default=False)

class RedeemCode(Base):  # 광고 시청 없이 바로 통과시키는 코드 (LootLabs의 "Redeem your code"에 대응)
    __tablename__ = "redeem_codes"
    hash: Mapped[str] = mapped_column(primary_key=True); link_id: Mapped[int] = mapped_column(ForeignKey("links.id"), index=True)
    used: Mapped[bool] = mapped_column(default=False)

class DeletedLink(Base):  # 수익 기록 보존을 위해 숨김 처리
    __tablename__ = "deleted_links"
    link_id: Mapped[int] = mapped_column(ForeignKey("links.id"), primary_key=True)
def alive(): return Link.id.not_in(select(DeletedLink.link_id))

def client_info(req):
    country = req.headers.get(os.getenv("COUNTRY_HEADER", "cf-ipcountry"), "").upper()
    mobile = re.search("Mobi|Android|iPhone|iPad", req.headers.get("user-agent", ""))
    return country, "mobile" if mobile else "desktop"

# ===== 공개 화면 다국어 (기본 영어, 접속 국가로 자동 전환) =====
LANG_BY_COUNTRY = {
    "KR": "ko", "JP": "ja", "CN": "zh", "TW": "zh", "HK": "zh",
    "ES": "es", "MX": "es", "AR": "es", "CO": "es", "CL": "es", "PE": "es",
    "BR": "pt", "PT": "pt", "FR": "fr", "DE": "de", "AT": "de", "CH": "de",
    "RU": "ru", "VN": "vi", "ID": "id", "TH": "th",
}
EN = {
    "nav_home": "Home", "nav_login": "Login", "nav_signup": "Sign up",
    "hero1": "You Create,", "hero2": "We Monetize.",
    "hero_sub": "Turn any link into a reward-locked link. We handle the ads and the payouts.",
    "btn_explore": "Explore", "email": "Email", "password": "Password (10+ characters)",
    "signup_title": "Sign up", "login_title": "Login",
    "signup_need": "Enter a valid email and a password of 10+ characters.",
    "signup_dupe": "That email is already registered.",
    "login_fail": "Login failed. Check your details or try again in 15 minutes.",
    "tasks": "COMPLETE TASKS", "to_continue": "TO CONTINUE", "claim": "Claim Reward",
    "need_all": "Please complete all tasks.", "retry": "Try again", "sec": "sec",
    "feat_title": "Why creators use ForgeLink",
    "feat1_t": "Random ad draw", "feat1_d": "Each visitor gets a fresh, random set of ads from your pool — not the same few every time.",
    "feat2_t": "Built-in anti-bypass", "feat2_d": "Signed postbacks, one-time unlock tokens, and server-side timing checks keep rewards honest.",
    "feat3_t": "Targeting", "feat3_d": "Limit any ad or link by country or device so the right audience sees the right offer.",
    "feat4_t": "Clear payouts", "feat4_d": "Track visits, completions and revenue per link, then request a payout from your dashboard.",
    "how_title": "How it works", "how_body": "Create a ForgeLink, point it at your destination, and share it. Visitors complete the tasks you set before they're redirected — you get paid for every completed ad.",
    "footer_note": "Built with LootForge.",
    "redeem_label": "Redeem your code", "redeem_ph": "Enter your code", "redeem_btn": "Redeem", "or_word": "or",
}
TR = {
"ko": {"nav_home":"홈","nav_login":"로그인","nav_signup":"회원가입","hero1":"당신은 만들고,","hero2":"우리는 수익화합니다.",
"hero_sub":"아무 링크나 보상형 잠금 링크로 바꾸세요. 광고와 정산은 저희가 맡습니다.","btn_explore":"둘러보기","email":"이메일",
"password":"비밀번호 (10자 이상)","signup_title":"회원가입","login_title":"로그인","signup_need":"이메일과 10자 이상 비밀번호를 입력하세요.",
"signup_dupe":"이미 가입된 이메일입니다.","login_fail":"로그인할 수 없습니다. 정보를 확인하거나 15분 뒤 시도하세요.",
"tasks":"작업을 완료하고","to_continue":"계속 진행하세요","claim":"보상 받기","need_all":"광고를 모두 시청해 주십시오.","retry":"다시 시도","sec":"초",
"feat_title":"크리에이터가 ForgeLink를 쓰는 이유",
"feat1_t":"무작위 광고 뽑기","feat1_d":"방문자마다 등록된 광고 중 무작위로 뽑아 보여줘서, 매번 똑같은 몇 개만 반복되지 않습니다.",
"feat2_t":"내장된 안티 바이패스","feat2_d":"서명된 완료 알림, 일회용 잠금 해제 토큰, 서버 시간 검증으로 보상이 정직하게 지급됩니다.",
"feat3_t":"국가·기기 타겟팅","feat3_d":"광고나 링크별로 국가나 기기를 제한해서 원하는 대상에게만 보여줄 수 있습니다.",
"feat4_t":"명확한 정산","feat4_d":"링크별 방문자·완료·수익을 확인하고, 대시보드에서 바로 출금을 신청하세요.",
"how_title":"이렇게 작동합니다","how_body":"ForgeLink를 만들고 목적지를 정해 공유하세요. 방문자가 정해진 작업을 완료해야 이동하고, 완료된 광고마다 수익이 쌓입니다.",
"footer_note":"LootForge로 만들었습니다.",
"redeem_label":"코드로 바로 받기","redeem_ph":"코드를 입력하세요","redeem_btn":"코드 사용","or_word":"또는"},
"ja": {"nav_home":"ホーム","nav_login":"ログイン","nav_signup":"新規登録","hero1":"あなたが作り、","hero2":"私たちが収益化する。",
"hero_sub":"どんなリンクも報酬ロック付きリンクに。広告と支払いはお任せください。","btn_explore":"探す","email":"メールアドレス",
"password":"パスワード（10文字以上）","signup_title":"新規登録","login_title":"ログイン","signup_need":"有効なメールアドレスと10文字以上のパスワードを入力してください。",
"signup_dupe":"このメールアドレスは既に登録されています。","login_fail":"ログインできません。情報を確認するか15分後に再試行してください。",
"tasks":"タスクを完了して","to_continue":"続行してください","claim":"報酬を受け取る","need_all":"すべての広告をご視聴ください。","retry":"再試行","sec":"秒"},
"es": {"nav_home":"Inicio","nav_login":"Acceder","nav_signup":"Registrarse","hero1":"Tú creas,","hero2":"nosotros monetizamos.",
"hero_sub":"Convierte cualquier enlace en un enlace con recompensa bloqueada. Nosotros gestionamos los anuncios y los pagos.",
"btn_explore":"Explorar","email":"Correo electrónico","password":"Contraseña (10+ caracteres)","signup_title":"Registrarse","login_title":"Acceder",
"signup_need":"Introduce un correo válido y una contraseña de 10+ caracteres.","signup_dupe":"Ese correo ya está registrado.",
"login_fail":"No se pudo iniciar sesión. Revisa tus datos o inténtalo de nuevo en 15 minutos.","tasks":"COMPLETA LAS TAREAS",
"to_continue":"PARA CONTINUAR","claim":"Reclamar recompensa","need_all":"Por favor completa todas las tareas.","retry":"Reintentar","sec":"seg"},
"pt": {"nav_home":"Início","nav_login":"Entrar","nav_signup":"Cadastrar","hero1":"Você cria,","hero2":"nós monetizamos.",
"hero_sub":"Transforme qualquer link em um link de recompensa bloqueada. Cuidamos dos anúncios e dos pagamentos.",
"btn_explore":"Explorar","email":"E-mail","password":"Senha (10+ caracteres)","signup_title":"Cadastrar","login_title":"Entrar",
"signup_need":"Informe um e-mail válido e uma senha com 10+ caracteres.","signup_dupe":"Este e-mail já está cadastrado.",
"login_fail":"Não foi possível entrar. Verifique os dados ou tente novamente em 15 minutos.","tasks":"COMPLETE AS TAREFAS",
"to_continue":"PARA CONTINUAR","claim":"Resgatar recompensa","need_all":"Conclua todas as tarefas.","retry":"Tentar novamente","sec":"seg"},
"fr": {"nav_home":"Accueil","nav_login":"Connexion","nav_signup":"Inscription","hero1":"Vous créez,","hero2":"nous monétisons.",
"hero_sub":"Transformez n'importe quel lien en lien à récompense verrouillée. Nous gérons les publicités et les paiements.",
"btn_explore":"Explorer","email":"E-mail","password":"Mot de passe (10 caractères min.)","signup_title":"Inscription","login_title":"Connexion",
"signup_need":"Saisissez un e-mail valide et un mot de passe d'au moins 10 caractères.","signup_dupe":"Cet e-mail est déjà inscrit.",
"login_fail":"Connexion impossible. Vérifiez vos informations ou réessayez dans 15 minutes.","tasks":"TERMINEZ LES TÂCHES",
"to_continue":"POUR CONTINUER","claim":"Réclamer la récompense","need_all":"Veuillez terminer toutes les tâches.","retry":"Réessayer","sec":"s"},
"de": {"nav_home":"Start","nav_login":"Anmelden","nav_signup":"Registrieren","hero1":"Du erstellst,","hero2":"wir monetarisieren.",
"hero_sub":"Verwandle jeden Link in einen belohnungsgesperrten Link. Wir kümmern uns um Anzeigen und Auszahlungen.",
"btn_explore":"Entdecken","email":"E-Mail","password":"Passwort (mind. 10 Zeichen)","signup_title":"Registrieren","login_title":"Anmelden",
"signup_need":"Gib eine gültige E-Mail und ein Passwort mit mind. 10 Zeichen ein.","signup_dupe":"Diese E-Mail ist bereits registriert.",
"login_fail":"Anmeldung fehlgeschlagen. Prüfe deine Daten oder versuche es in 15 Minuten erneut.","tasks":"AUFGABEN ERLEDIGEN",
"to_continue":"UM FORTZUFAHREN","claim":"Belohnung einlösen","need_all":"Bitte alle Aufgaben abschließen.","retry":"Erneut versuchen","sec":"Sek."},
"zh": {"nav_home":"首页","nav_login":"登录","nav_signup":"注册","hero1":"你创作，","hero2":"我们变现。",
"hero_sub":"把任意链接变成需完成任务才能解锁的链接，广告和结算都交给我们。","btn_explore":"浏览","email":"邮箱",
"password":"密码（10位以上）","signup_title":"注册","login_title":"登录","signup_need":"请输入有效邮箱和10位以上的密码。",
"signup_dupe":"该邮箱已注册。","login_fail":"登录失败，请检查信息或15分钟后重试。","tasks":"完成任务","to_continue":"以继续",
"claim":"领取奖励","need_all":"请观看完所有广告。","retry":"重试","sec":"秒"},
"ru": {"nav_home":"Главная","nav_login":"Вход","nav_signup":"Регистрация","hero1":"Вы создаёте,","hero2":"мы монетизируем.",
"hero_sub":"Превратите любую ссылку в ссылку с наградой. Рекламу и выплаты мы берём на себя.","btn_explore":"Обзор","email":"Эл. почта",
"password":"Пароль (от 10 символов)","signup_title":"Регистрация","login_title":"Вход","signup_need":"Введите действующий email и пароль от 10 символов.",
"signup_dupe":"Эта почта уже зарегистрирована.","login_fail":"Не удалось войти. Проверьте данные или попробуйте снова через 15 минут.",
"tasks":"ВЫПОЛНИТЕ ЗАДАНИЯ","to_continue":"ЧТОБЫ ПРОДОЛЖИТЬ","claim":"Забрать награду","need_all":"Пожалуйста, выполните все задания.","retry":"Повторить","sec":"сек"},
"vi": {"nav_home":"Trang chủ","nav_login":"Đăng nhập","nav_signup":"Đăng ký","hero1":"Bạn sáng tạo,","hero2":"chúng tôi kiếm tiền.",
"hero_sub":"Biến bất kỳ liên kết nào thành liên kết khóa phần thưởng. Chúng tôi lo quảng cáo và thanh toán.","btn_explore":"Khám phá","email":"Email",
"password":"Mật khẩu (từ 10 ký tự)","signup_title":"Đăng ký","login_title":"Đăng nhập","signup_need":"Nhập email hợp lệ và mật khẩu từ 10 ký tự.",
"signup_dupe":"Email này đã được đăng ký.","login_fail":"Đăng nhập thất bại. Kiểm tra lại thông tin hoặc thử lại sau 15 phút.",
"tasks":"HOÀN THÀNH NHIỆM VỤ","to_continue":"ĐỂ TIẾP TỤC","claim":"Nhận thưởng","need_all":"Vui lòng hoàn thành tất cả nhiệm vụ.","retry":"Thử lại","sec":"giây"},
}
def lang_for(req):
    forced = req.query_params.get("lang")
    if forced == "en" or forced in TR: req.session["lang"] = forced
    code = req.session.get("lang") or LANG_BY_COUNTRY.get(client_info(req)[0], "en")
    return code
def L_of(code):
    d = dict(EN); d.update(TR.get(code, {})); return d

def allowed(rule, req):
    country, device = client_info(req)
    if not rule: return True
    return (not rule.countries or country in rule.countries.split(",")) and (not rule.devices or device == rule.devices)
def rules(f):
    codes = [c.strip().upper() for c in str(f.get("countries", "")).split(",") if c.strip()]
    device = str(f.get("devices", ""))
    if any(len(c) != 2 or not c.isalpha() for c in codes) or device not in ("", "mobile", "desktop"):
        raise HTTPException(400, "국가는 KR,US 형식으로 입력하세요")
    return ",".join(codes), device
async def read_image(f):
    file = f.get("image")
    if not getattr(file, "filename", ""): return None
    data = await file.read(500_001)
    kind = "image/png" if data[:8] == b"\x89PNG\r\n\x1a\n" else "image/jpeg" if data[:3] == b"\xff\xd8\xff" else "image/webp" if data[:4] == b"RIFF" and data[8:12] == b"WEBP" else None
    if len(data) > 500_000 or not kind: raise HTTPException(400, "500KB 이하의 PNG, JPG, WEBP만 가능합니다")
    return data, kind
def meta_for(s, ad_id):
    m = s.get(AdMeta, ad_id)
    if not m: m = AdMeta(ad_id=ad_id, countries="", devices="", deleted=False); s.add(m)
    return m
def chart(s, owner=None):
    q = select(CompletionTime.ts, Ledger.publisher_micros).join(Ledger, Ledger.completion_id == CompletionTime.completion_id)
    if owner:
        q = q.join(Completion, Completion.id == CompletionTime.completion_id).join(Visit).join(Owner, Owner.link_id == Visit.link_id).where(Owner.user_id == owner)
    today = datetime.now(timezone.utc).date()
    days = {today - timedelta(days=i): 0 for i in range(13, -1, -1)}
    for ts, money in s.execute(q.where(CompletionTime.ts > time.time() - 15 * 86400)):
        d = datetime.fromtimestamp(ts, timezone.utc).date()
        if d in days: days[d] += money
    top = max(days.values()) or 1
    return [(d.strftime("%m/%d"), v / 1e6, round(v / top * 100)) for d, v in days.items()]

def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt + "$" + hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex()
def check_pw(pw, stored): return hmac.compare_digest(hash_pw(pw, stored.split("$")[0]), stored)
def sha(s): return hashlib.sha256(s.encode()).hexdigest()
ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
def alnum32(): return "".join(secrets.choice(ALNUM) for _ in range(32))  # 영문+숫자 32자리
def db():
    with Session(engine) as s: yield s

Base.metadata.create_all(engine)
with Session(engine) as s:
    if not s.scalar(select(Admin)):
        s.add(Admin(username=os.getenv("ADMIN_USERNAME", "admin"), password=hash_pw(os.environ["ADMIN_INITIAL_PASSWORD"]))); s.commit()

app = FastAPI()
app.add_middleware(SessionMiddleware, secret_key=SECRET, https_only=os.getenv("HTTPS_ONLY") == "1", same_site="lax", max_age=60*60*24*7)
TEMPLATES = {}
env = Environment(loader=DictLoader(TEMPLATES), autoescape=True)
# ===== 요청 폭주 완화 (대규모 디도스는 Render 앞단의 Cloudflare가 담당) =====
RATE_LIMIT = int(os.getenv("RATE_LIMIT", "120"))   # IP당 1분 전체 요청
POST_LIMIT = int(os.getenv("POST_LIMIT", "20"))    # IP당 1분 POST (로그인, 가입 등)
MAX_BODY = 1_000_000
def over(key, limit):
    now = time.time()
    if len(hits) > 10000: hits.clear()  # 메모리 보호
    recent = [t for t in hits.get(key, []) if t > now - 60]
    if len(recent) >= limit: hits[key] = recent; return True
    hits[key] = recent + [now]
    return False
def refuse(code, msg): return Response(msg, code, headers={"Retry-After": "60"} if code == 429 else None, media_type="text/plain; charset=utf-8")

@app.middleware("http")
async def guard(req: Request, call_next):
    path, ip = req.url.path, req.headers.get("cf-connecting-ip") or req.client.host
    if req.method == "POST" and not path.startswith("/api/v1/"):
        size = req.headers.get("content-length", "")
        if not size.isdigit(): return refuse(411, "Content-Length가 필요합니다")
        if int(size) > MAX_BODY: return refuse(413, "요청이 너무 큽니다")
    # 광고업체 알림(서명 검증)과 상태 확인은 횟수 제한에서 제외
    if path != "/health" and not path.startswith("/api/v1/webhooks/") and not path.startswith("/api/v1/links") and path != "/api/v1/verify":
        if over(ip, RATE_LIMIT) or (req.method == "POST" and "/beat/" not in path and path != "/api/v1/verify" and over("p:" + ip, POST_LIMIT)):
            return refuse(429, "요청이 너무 많습니다. 1분 뒤에 다시 시도해 주세요.")
    res = await call_next(req)
    res.headers.update({"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff"})
    if path.startswith("/l/"): res.headers.update({"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})
    return res

@app.exception_handler(HTTPException)
async def show_error(req: Request, e: HTTPException):
    if e.status_code == 303: return RedirectResponse(e.headers["Location"], 303)
    if req.url.path.startswith("/api/"): return Response(json.dumps({"detail": e.detail}), e.status_code, media_type="application/json")
    res = page(req, "message", error=e.detail); res.status_code = e.status_code
    return res

def page(req, name, **kw):
    req.session.setdefault("csrf", secrets.token_urlsafe(24))
    return HTMLResponse(env.get_template(name).render(csrf=req.session["csrf"], L=L_of(lang_for(req)), **kw))
def go(url): return RedirectResponse(url, 303)
async def form(req: Request):
    f = await req.form()
    if not hmac.compare_digest(str(f.get("csrf", "")).encode(), req.session.get("csrf", "-").encode()):
        raise HTTPException(403, "CSRF")
    return f
def admin(req: Request, s: Session = Depends(db)):
    a = s.get(Admin, req.session.get("admin", 0))
    if not a or req.session.get("pw") != a.password[-16:]: raise HTTPException(303, headers={"Location": "/admin/login"})
    if a.must_change and req.url.path != "/admin/password": raise HTTPException(303, headers={"Location": "/admin/password"})
    return a
def web_url(u):
    p = urlparse(u)
    if p.scheme not in ("http", "https") or not p.netloc: raise HTTPException(400, "http(s) URL만 가능합니다")
    return u

@app.get("/health")
def health(s: Session = Depends(db)): s.execute(select(1)); return {"ok": True}

fails: dict[str, list[float]] = {}
@app.get("/admin/login")
def login_page(req: Request): return page(req, "login")
@app.post("/admin/login")
def login(req: Request, f=Depends(form), s: Session = Depends(db)):
    ip = req.client.host
    fails[ip] = [t for t in fails.get(ip, []) if t > time.time() - 900]
    if len(fails[ip]) >= 5: return page(req, "login", error="15분 뒤에 다시 시도해 주세요.")
    a = s.scalar(select(Admin).where(Admin.username == f.get("username")))
    if not a or not check_pw(str(f.get("password")), a.password):
        fails[ip].append(time.time()); return page(req, "login", error="아이디 또는 비밀번호가 다릅니다.")
    req.session.clear(); req.session.update(admin=a.id, pw=a.password[-16:]); return go("/admin")
@app.get("/admin/password")
def pw_page(req: Request, a=Depends(admin)): return page(req, "password")
@app.post("/admin/password")
def pw_change(req: Request, a=Depends(admin), f=Depends(form), s: Session = Depends(db)):
    new = str(f.get("password"))
    if len(new) < 10 or check_pw(new, a.password): return page(req, "password", error="기존과 다른 10자 이상으로 입력하세요.")
    me = s.get(Admin, a.id); me.password = hash_pw(new); me.must_change = False; s.commit()
    req.session["pw"] = me.password[-16:]; return go("/admin")
@app.post("/admin/logout")
def logout(req: Request, f=Depends(form)): req.session.clear(); return go("/admin/login")

@app.get("/admin")
def dash(req: Request, a=Depends(admin), s: Session = Depends(db)):
    done = dict(s.execute(select(Completion.ad_id, func.count()).group_by(Completion.ad_id)).all())
    gross, pub = s.execute(select(func.coalesce(func.sum(Ledger.gross_micros), 0), func.coalesce(func.sum(Ledger.publisher_micros), 0))).one()
    meta = {x.ad_id: x for x in s.scalars(select(AdMeta))}
    ads = [x for x in s.scalars(select(Ad).order_by(Ad.id)) if not (x.id in meta and meta[x.id].deleted)]
    return page(req, "admin", ads=ads, meta=meta, links=s.scalars(select(Link).where(alive())).all(), done=done,
                gross=gross/1e6, pub=pub/1e6, base=str(req.base_url), bars=chart(s))
@app.post("/admin/ads")
async def add_ad(a=Depends(admin), f=Depends(form), s: Session = Depends(db)):
    img, (countries, devices) = await read_image(f), rules(f)
    ad = Ad(title=f["title"], description=f["description"], url=web_url(f["url"]), offer_id=f["offer_id"], seconds=int(f["seconds"]))
    s.add(ad)
    try: s.flush()
    except IntegrityError: raise HTTPException(400, "Offer ID가 중복됩니다 (삭제한 광고 포함)")
    x = meta_for(s, ad.id); x.countries, x.devices = countries, devices
    if img: x.image, x.image_type = img
    s.commit(); return go("/admin")
@app.post("/admin/ads/{ad_id}/{action}")
async def change_ad(ad_id: int, action: str, a=Depends(admin), f=Depends(form), s: Session = Depends(db)):
    ad = s.get(Ad, ad_id)
    if not ad or action not in ("toggle", "edit", "delete"): raise HTTPException(404)
    x = meta_for(s, ad_id)
    if x.deleted: raise HTTPException(404)
    if action == "toggle": ad.active = not ad.active
    elif action == "delete": ad.active, x.deleted, x.image = False, True, None  # 수익 기록 보존
    else:
        img = await read_image(f)
        x.countries, x.devices = rules(f)
        ad.title, ad.description, ad.url, ad.seconds = f["title"], f["description"], web_url(f["url"]), int(f["seconds"])
        if img: x.image, x.image_type = img
    s.commit(); return go("/admin")
@app.get("/img/{ad_id}")
def image(ad_id: int, s: Session = Depends(db)):
    x = s.get(AdMeta, ad_id)
    if not x or not x.image: raise HTTPException(404)
    return Response(x.image, media_type=x.image_type, headers={"X-Content-Type-Options": "nosniff"})
@app.post("/admin/links")
def add_link(a=Depends(admin), f=Depends(form), s: Session = Depends(db)):
    countries, devices = rules(f)
    l = Link(name=f["name"], slug=secrets.token_urlsafe(6), target=web_url(f["target"]), required=max(1, int(f["required"])))
    s.add(l); s.flush(); s.add(LinkRule(link_id=l.id, countries=countries, devices=devices)); s.commit()
    return go("/admin")

new_sessions: dict[str, list[float]] = {}
NEW_SESSION_LIMIT = int(os.getenv("NEW_SESSION_LIMIT", "20"))  # IP당 1시간에 새로 만들 수 있는 세션 수 (농장식 우회 방지)
def visit_for(req, s, slug):
    link = s.scalar(select(Link).where(Link.slug == slug, alive()))
    if not link: raise HTTPException(404, "링크가 없습니다")
    if not allowed(s.get(LinkRule, link.id), req): raise HTTPException(403, "이 국가 또는 기기에서는 이용할 수 없는 링크입니다")
    who = req.session.setdefault("visitor", secrets.token_urlsafe(24))
    q = select(Visit).where(Visit.link_id == link.id, Visit.visitor == who)
    v = s.scalar(q)
    if not v:
        ip = req.headers.get("cf-connecting-ip") or req.client.host
        now = time.time()
        if len(new_sessions) > 10000: new_sessions.clear()
        recent = [t for t in new_sessions.get(ip, []) if t > now - 3600]
        if len(recent) >= NEW_SESSION_LIMIT: raise HTTPException(429, "요청이 너무 많습니다. 잠시 후 다시 시도해 주세요.")
        new_sessions[ip] = recent + [now]
        pool = [i for i in s.scalars(select(Ad.id).where(Ad.active).order_by(Ad.id)) if allowed(s.get(AdMeta, i), req)]
        ids = random.sample(pool, min(link.required, len(pool)))
        if not ids: raise HTTPException(503, "지금은 참여할 수 있는 광고가 부족합니다")
        v = Visit(id=secrets.token_urlsafe(24), link_id=link.id, visitor=who, ad_ids=json.dumps(list(ids))); s.add(v); s.commit()
    ua = sha(req.headers.get("user-agent", ""))
    g = s.get(VisitGuard, v.id)
    if not g: s.add(VisitGuard(session_id=v.id, ua_hash=ua)); s.commit()
    elif g.ua_hash != ua: raise HTTPException(403, "처음 접속한 브라우저에서 다시 시도해 주세요")
    ids = json.loads(v.ad_ids)
    done = set(s.scalars(select(Completion.ad_id).where(Completion.session_id == v.id)))
    ids = [i for i in ids if i in done or not ((x := s.get(AdMeta, i)) and x.deleted)]
    if not ids: raise HTTPException(503, "광고가 종료되었습니다")
    # Offer ID가 timer-로 시작하면: 클릭 후 정해진 시간이 지나 돌아오면 완료 (수익 기록 없음)
    for c in s.scalars(select(AdClick).where(AdClick.session_id == v.id)).all():
        ad = s.get(Ad, c.ad_id)
        if ad.offer_id.startswith("timer-") and c.ad_id in ids and c.ad_id not in done and time.time() - c.ts >= ad.seconds:
            s.add(Completion(transaction_id=f"timer:{v.id}:{ad.id}", session_id=v.id, ad_id=ad.id))
            try: s.commit()
            except IntegrityError: s.rollback()
            done.add(c.ad_id)
    return link, v, ids, done

@app.get("/l/{slug}")
def locker(slug: str, req: Request, s: Session = Depends(db)):
    link, v, ids, done = visit_for(req, s, slug)
    imgs = set(s.scalars(select(AdMeta.ad_id).where(AdMeta.image.is_not(None))))
    return page(req, "locker", imgs=imgs, slug=slug, ads=[s.get(Ad, i) for i in ids], done=done, total=len(ids))
@app.get("/l/{slug}/go/{ad_id}")
def open_ad(slug: str, ad_id: int, req: Request, s: Session = Depends(db)):
    link, v, ids, done = visit_for(req, s, slug)
    ad = s.get(Ad, ad_id)
    if ad_id not in ids or not ad: raise HTTPException(404)
    if not s.get(AdClick, (v.id, ad_id)):
        s.add(AdClick(session_id=v.id, ad_id=ad_id, ts=int(time.time()))); s.commit()
    if ad.offer_id.startswith("view-"): return go(f"/l/{slug}/view/{ad_id}")
    return go(ad.url.replace("{session_id}", quote(v.id)))
@app.get("/l/{slug}/view/{ad_id}")
def view_ad(slug: str, ad_id: int, req: Request, s: Session = Depends(db)):
    link, v, ids, done = visit_for(req, s, slug)
    ad = s.get(Ad, ad_id)
    if ad_id not in ids or not ad or not ad.offer_id.startswith("view-"): raise HTTPException(404)
    p = s.get(ViewProgress, (v.id, ad_id))
    if not p: p = ViewProgress(session_id=v.id, ad_id=ad_id, last=time.time(), seconds=0); s.add(p); s.commit()
    x = s.get(AdMeta, ad_id)
    return page(req, "view", ad=ad, slug=slug, image=bool(x and x.image), done=ad_id in done, have=int(p.seconds))
@app.post("/l/{slug}/beat/{ad_id}")
def beat(slug: str, ad_id: int, req: Request, f=Depends(form), s: Session = Depends(db)):
    link, v, ids, done = visit_for(req, s, slug)
    ad, p = s.get(Ad, ad_id), s.get(ViewProgress, (v.id, ad_id), with_for_update=True)
    if ad_id not in ids or not p or not ad.offer_id.startswith("view-"): raise HTTPException(404)
    now = time.time(); gap = now - p.last
    if 0 < gap <= 8: p.seconds += min(gap, 6)  # 화면을 벗어난 긴 공백은 세지 않음
    p.last = now
    finished = ad_id in done or p.seconds >= ad.seconds
    if finished and ad_id not in done: s.add(Completion(transaction_id=f"view:{v.id}:{ad_id}", session_id=v.id, ad_id=ad_id))
    try: s.commit()
    except IntegrityError: s.rollback()
    return {"done": finished, "seconds": int(p.seconds)}

def issue_unlock(s, session_id):
    raw = secrets.token_urlsafe(32)
    s.add(Token(hash=sha(raw), session_id=session_id, expires=int(time.time()) + 120))
    return raw

@app.post("/l/{slug}/claim")
def claim(slug: str, req: Request, f=Depends(form), s: Session = Depends(db)):
    link, v, ids, done = visit_for(req, s, slug)
    if not set(ids) <= done:
        imgs = set(s.scalars(select(AdMeta.ad_id).where(AdMeta.image.is_not(None))))
        msg = L_of(lang_for(req))["need_all"]
        res = page(req, "locker", error=msg, imgs=imgs, slug=slug, ads=[s.get(Ad, i) for i in ids], done=done, total=len(ids))
        res.status_code = 403
        return res
    raw = issue_unlock(s, v.id); s.commit()
    return go(f"/l/{slug}/unlock/{raw}")
@app.post("/l/{slug}/redeem")
def redeem(slug: str, req: Request, f=Depends(form), s: Session = Depends(db)):
    link, v, ids, done = visit_for(req, s, slug)
    code = str(f.get("code", "")).strip().upper()
    h = sha(code) if code else ""
    r = s.execute(update(RedeemCode).where(RedeemCode.hash == h, RedeemCode.link_id == link.id, RedeemCode.used.is_(False)).values(used=True))
    if r.rowcount != 1:
        s.rollback()
        imgs = set(s.scalars(select(AdMeta.ad_id).where(AdMeta.image.is_not(None))))
        res = page(req, "locker", error="유효하지 않거나 이미 사용된 코드입니다.", imgs=imgs, slug=slug, ads=[s.get(Ad, i) for i in ids], done=done, total=len(ids))
        res.status_code = 403
        return res
    raw = issue_unlock(s, v.id); s.commit()
    return go(f"/l/{slug}/unlock/{raw}")
@app.get("/l/{slug}/unlock/{raw}")
def unlock(slug: str, raw: str, req: Request, s: Session = Depends(db)):
    link, v, _, _ = visit_for(req, s, slug)
    used = s.execute(update(Token).where(Token.hash == sha(raw), Token.session_id == v.id, Token.used.is_(False), Token.expires > int(time.time())).values(used=True))
    if used.rowcount != 1: raise HTTPException(403, "만료되었거나 사용한 토큰입니다")
    target, owner = link.target, s.get(Owner, link.id)
    if owner and s.get(AntiBypassKey, owner.user_id):
        pass_raw = secrets.token_urlsafe(32)
        s.add(PassToken(hash=sha(pass_raw), user_id=owner.user_id, link_id=link.id, expires=int(time.time()) + 300))
        u = urlparse(target)
        target = u._replace(query=(u.query + "&" if u.query else "") + "lf_token=" + pass_raw).geturl()
    s.commit(); return go(target)

@app.post("/api/v1/webhooks/offers/custom")
async def postback(req: Request, s: Session = Depends(db)):
    body = await req.body()
    sig = hmac.new(POSTBACK_SECRET, body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig.encode(), req.headers.get("x-signature", "").encode()): raise HTTPException(401)
    try:
        d = json.loads(body); tx, sid, offer, gross = str(d["transaction_id"]), str(d["session_id"]), str(d["offer_id"]), int(d["revenue_micros"])
    except (ValueError, KeyError, TypeError): raise HTTPException(400)
    v = s.get(Visit, sid); ad = s.scalar(select(Ad).where(Ad.offer_id == offer))
    if not v or not ad or ad.id not in json.loads(v.ad_ids) or gross < 0: raise HTTPException(400)
    click = s.get(AdClick, (sid, ad.id))
    if not click or time.time() - click.ts < MIN_SECONDS:
        if not s.scalar(select(Completion).where(Completion.transaction_id == tx)):
            raise HTTPException(409, "no_click_or_too_fast")
    try:
        c = Completion(transaction_id=tx, session_id=sid, ad_id=ad.id); s.add(c); s.flush()
        s.add(Ledger(completion_id=c.id, gross_micros=gross, publisher_micros=gross * SHARE // 100)); s.add(CompletionTime(completion_id=c.id, ts=int(time.time()))); s.commit()
    except IntegrityError:
        s.rollback(); return {"status": "duplicate"}
    return {"status": "ok"}

# ===== 퍼블리셔, 출금 =====
class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = pk(); email: Mapped[str] = mapped_column(unique=True); password: Mapped[str]
class Owner(Base):
    __tablename__ = "link_owners"
    link_id: Mapped[int] = mapped_column(ForeignKey("links.id"), primary_key=True); user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
class Payout(Base):
    __tablename__ = "payout_requests"
    id: Mapped[int] = pk(); user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    micros: Mapped[int]; method: Mapped[str]; status: Mapped[str] = mapped_column(default="pending"); created: Mapped[int]
router = APIRouter()
MIN_PAYOUT = 5_000_000
STATUS = {"pending": "승인 대기", "approved": "승인됨", "paid": "지급 완료", "rejected": "거절됨"}

def user(req: Request, s: Session = Depends(db)):
    u = s.get(User, req.session.get("user", 0))
    if not u: raise HTTPException(303, headers={"Location": "/login"})
    return u
def sign_in(req, u):
    req.session.clear(); req.session["user"] = u.id; return go("/dashboard")

@router.get("/")
def landing(req: Request): return page(req, "landing")
@router.get("/signup")
def signup_page(req: Request):
    Lx = L_of(lang_for(req)); return page(req, "auth", title=Lx["signup_title"], action="/signup")
@router.post("/signup")
def signup(req: Request, f=Depends(form), s: Session = Depends(db)):
    Lx = L_of(lang_for(req))
    email, pw = str(f.get("email", "")).strip().lower(), str(f.get("password", ""))
    if "@" not in email or len(pw) < 10: return page(req, "auth", title=Lx["signup_title"], action="/signup", error=Lx["signup_need"])
    u = User(email=email, password=hash_pw(pw)); s.add(u)
    try: s.commit()
    except IntegrityError: return page(req, "auth", title=Lx["signup_title"], action="/signup", error=Lx["signup_dupe"])
    return sign_in(req, u)
@router.get("/login")
def login_page(req: Request):
    Lx = L_of(lang_for(req)); return page(req, "auth", title=Lx["login_title"], action="/login")
@router.post("/login")
def login(req: Request, f=Depends(form), s: Session = Depends(db)):
    key = "u:" + req.client.host
    fails[key] = [x for x in fails.get(key, []) if x > time.time() - 900]
    u = s.scalar(select(User).where(User.email == str(f.get("email", "")).strip().lower()))
    if len(fails[key]) >= 5 or not u or not check_pw(str(f.get("password", "")), u.password):
        fails[key].append(time.time())
        Lx = L_of(lang_for(req)); return page(req, "auth", title=Lx["login_title"], action="/login", error=Lx["login_fail"])
    return sign_in(req, u)
@router.post("/logout")
def logout(req: Request, f=Depends(form)): req.session.clear(); return go("/")

def balance(s, uid):
    earned = s.scalar(select(func.coalesce(func.sum(Ledger.publisher_micros), 0)).join(Completion, Completion.id == Ledger.completion_id)
        .join(Visit, Visit.id == Completion.session_id).join(Owner, Owner.link_id == Visit.link_id).where(Owner.user_id == uid))
    held = s.scalar(select(func.coalesce(func.sum(Payout.micros), 0)).where(Payout.user_id == uid, Payout.status != "rejected"))
    return earned, earned - held

@router.get("/dashboard")
def dashboard(req: Request, u=Depends(user), s: Session = Depends(db)):
    rows = []
    for l in s.scalars(select(Link).join(Owner, Owner.link_id == Link.id).where(Owner.user_id == u.id, alive())):
        visits = s.scalar(select(func.count()).select_from(Visit).where(Visit.link_id == l.id))
        done, money = s.execute(select(func.count(Completion.id), func.coalesce(func.sum(Ledger.publisher_micros), 0))
            .select_from(Completion).join(Visit).outerjoin(Ledger).where(Visit.link_id == l.id)).one()
        rows.append((l, visits, done, money / 1e6))
    earned, free = balance(s, u.id)
    return page(req, "dash", bars=chart(s, u.id), rows=rows, earned=earned/1e6, free=free/1e6, base=str(req.base_url), status=STATUS,
                payouts=s.scalars(select(Payout).where(Payout.user_id == u.id).order_by(Payout.id.desc())).all())
@router.post("/dashboard/links")
def new_link(u=Depends(user), f=Depends(form), s: Session = Depends(db)):
    countries, devices = rules(f)
    l = Link(name=f["name"], slug=secrets.token_urlsafe(6), target=web_url(f["target"]), required=min(10, max(1, int(f["required"]))))
    s.add(l); s.flush(); s.add(Owner(link_id=l.id, user_id=u.id)); s.add(LinkRule(link_id=l.id, countries=countries, devices=devices)); s.commit(); return go("/dashboard")
@router.post("/dashboard/payouts")
def request_payout(u=Depends(user), f=Depends(form), s: Session = Depends(db)):
    s.execute(select(User).where(User.id == u.id).with_for_update())  # 동시 신청으로 잔액이 두 번 빠지는 것 방지
    free = balance(s, u.id)[1]
    if free < MIN_PAYOUT: raise HTTPException(400, "최소 출금액은 $5입니다")
    s.add(Payout(user_id=u.id, micros=free, method=str(f["method"])[:200], created=int(time.time()))); s.commit()
    return go("/dashboard")

@router.get("/admin/payouts")
def payouts(req: Request, a=Depends(admin), s: Session = Depends(db)):
    rows = s.execute(select(Payout, User.email).join(User).order_by(Payout.id.desc())).all()
    return page(req, "payouts", rows=rows, status=STATUS)
@router.post("/admin/payouts/{pid}/{action}")
def decide(pid: int, action: str, a=Depends(admin), f=Depends(form), s: Session = Depends(db)):
    p = s.get(Payout, pid, with_for_update=True)
    allowed = {("pending", "approved"), ("pending", "rejected"), ("approved", "paid"), ("approved", "rejected")}
    if not p or (p.status, action) not in allowed: raise HTTPException(400)
    p.status = action; s.commit(); return go("/admin/payouts")

Base.metadata.create_all(engine)
@router.post("/dashboard/apikey")
def make_key(req: Request, u=Depends(user), f=Depends(form), s: Session = Depends(db)):
    raw = "ForgeLink_" + alnum32()
    s.merge(ApiKey(user_id=u.id, hash=sha(raw))); s.commit()
    return page(req, "apikey", key=raw, base=str(req.base_url), kind="link")
@router.post("/dashboard/antibypass-key")
def make_antibypass_key(req: Request, u=Depends(user), f=Depends(form), s: Session = Depends(db)):
    raw = "bypass_" + alnum32()
    s.merge(AntiBypassKey(user_id=u.id, hash=sha(raw))); s.commit()
    return page(req, "apikey", key=raw, base=str(req.base_url), kind="antibypass")

def key_user(req: Request, s: Session = Depends(db)):  # 링크 API 키 전용
    k = s.scalar(select(ApiKey).where(ApiKey.hash == sha(req.headers.get("x-api-key", ""))))
    if not k: raise HTTPException(401, "invalid_api_key")
    return k.user_id
def antibypass_key_user(req: Request, s: Session = Depends(db)):  # 안티 바이패스 API 키 전용. 링크 API 키로는 인증되지 않음
    k = s.scalar(select(AntiBypassKey).where(AntiBypassKey.hash == sha(req.headers.get("x-api-key", ""))))
    if not k: raise HTTPException(401, "invalid_api_key")
    return k.user_id

@router.get("/api/v1/links")
def api_list_links(uid=Depends(key_user), s: Session = Depends(db)):
    out = []
    for l in s.scalars(select(Link).join(Owner, Owner.link_id == Link.id).where(Owner.user_id == uid, alive())):
        visits = s.scalar(select(func.count()).select_from(Visit).where(Visit.link_id == l.id))
        done, money = s.execute(select(func.count(Completion.id), func.coalesce(func.sum(Ledger.publisher_micros), 0))
            .select_from(Completion).join(Visit).outerjoin(Ledger).where(Visit.link_id == l.id)).one()
        out.append({"id": l.id, "name": l.name, "slug": l.slug, "url": f"/l/{l.slug}", "target": l.target,
                    "required": l.required, "visits": visits, "completions": done, "revenue_usd": round(money / 1e6, 6)})
    return {"links": out}

@router.post("/api/v1/links")
async def api_create_link(req: Request, uid=Depends(key_user), s: Session = Depends(db)):
    try: d = await req.json()
    except Exception: raise HTTPException(400, "invalid_json")
    name, target = str(d.get("name", ""))[:200], str(d.get("target", ""))
    required = max(1, min(10, int(d.get("required", 1))))
    countries = ",".join(c.strip().upper() for c in str(d.get("countries", "")).split(",") if c.strip())
    devices = str(d.get("devices", ""))
    if not name or devices not in ("", "mobile", "desktop") or any(len(c) != 2 for c in countries.split(",") if c):
        raise HTTPException(400, "invalid_fields")
    l = Link(name=name, slug=secrets.token_urlsafe(6), target=web_url(target), required=required)
    s.add(l); s.flush(); s.add(Owner(link_id=l.id, user_id=uid)); s.add(LinkRule(link_id=l.id, countries=countries, devices=devices)); s.commit()
    return {"id": l.id, "slug": l.slug, "url": f"/l/{l.slug}"}

@router.post("/api/v1/verify")
async def verify(req: Request, uid=Depends(antibypass_key_user), s: Session = Depends(db)):
    try: token = str((await req.json())["token"])
    except (ValueError, KeyError, TypeError): raise HTTPException(400, "token_required")
    q = (PassToken.hash == sha(token), PassToken.user_id == uid)
    r = s.execute(update(PassToken).where(*q, PassToken.used.is_(False), PassToken.expires > int(time.time())).values(used=True))
    if r.rowcount != 1: s.rollback(); return {"valid": False}
    link_id = s.scalar(select(PassToken.link_id).where(*q)); s.commit()
    return {"valid": True, "link": s.get(Link, link_id).slug}

@router.post("/dashboard/links/{link_id}/delete")
def delete_own(link_id: int, u=Depends(user), f=Depends(form), s: Session = Depends(db)):
    o = s.get(Owner, link_id)
    if not o or o.user_id != u.id: raise HTTPException(404, "링크가 없습니다")
    s.merge(DeletedLink(link_id=link_id)); s.commit(); return go("/dashboard")

def gen_codes(s, link_id, count):
    codes = []
    for _ in range(count):
        code = "FL-" + alnum32()[:10].upper()
        s.add(RedeemCode(hash=sha(code), link_id=link_id)); codes.append(code)
    return codes
@router.post("/dashboard/links/{link_id}/codes")
def make_codes_own(req: Request, link_id: int, u=Depends(user), f=Depends(form), s: Session = Depends(db)):
    o = s.get(Owner, link_id)
    if not o or o.user_id != u.id: raise HTTPException(404, "링크가 없습니다")
    count = max(1, min(20, int(f.get("count", 1))))
    codes = gen_codes(s, link_id, count); s.commit()
    return page(req, "codes", codes=codes, back="/dashboard")
@app.post("/admin/links/{link_id}/codes")
def make_codes_admin(req: Request, link_id: int, a=Depends(admin), f=Depends(form), s: Session = Depends(db)):
    if not s.get(Link, link_id): raise HTTPException(404, "링크가 없습니다")
    count = max(1, min(20, int(f.get("count", 1))))
    codes = gen_codes(s, link_id, count); s.commit()
    return page(req, "codes", codes=codes, back="/admin")
app.include_router(router)

# ===== 화면 =====
BASE = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>LootForge</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 40 40'%3E%3Crect width='40' height='40' rx='9' fill='%2307070b'/%3E%3Crect x='11' y='18' width='18' height='13' rx='3' fill='none' stroke='%23f2c230' stroke-width='2.2'/%3E%3Cpath d='M15 18v-4a5 5 0 0 1 10 0v4' fill='none' stroke='%23f2c230' stroke-width='2.2' stroke-linecap='round'/%3E%3Ccircle cx='20' cy='24' r='2' fill='%23a3e635'/%3E%3C/svg%3E">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Sora:wght@400;600;700;800&display=swap" rel="stylesheet">
<style>:root{--bg:#07070b;--panel:#121119;--panel2:#17151f;--border:#27242f;--gold:#f2c230;--lime:#a3e635;--text:#f4f3f7;--muted:#9a97a8}
*{box-sizing:border-box}
body{margin:0;color:var(--text);font:16px/1.55 "Sora",system-ui,sans-serif;letter-spacing:.1px;
background:radial-gradient(640px 420px at 85% -8%,rgba(242,194,48,.10),transparent 60%),
radial-gradient(520px 360px at -10% 15%,rgba(163,230,53,.07),transparent 60%),var(--bg);background-attachment:fixed}
main{max-width:680px;margin:auto;padding:22px}
h1,h2,h3{font-family:"Sora",system-ui,sans-serif;font-weight:700;letter-spacing:-.2px}
.row{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:16px;margin:10px 0;overflow-wrap:anywhere}
.done{border-color:var(--lime)}small{color:var(--muted)}a{color:var(--gold)}
select,input{width:100%;padding:11px;margin:4px 0;border-radius:9px;border:1px solid var(--border);background:#0c0c13;color:var(--text);font-family:inherit}
button{background:var(--lime);color:#0b1430;border:0;border-radius:9px;padding:11px 17px;font-weight:700;cursor:pointer;font-family:inherit;transition:transform .12s ease,box-shadow .12s ease}
button:hover:not(:disabled){transform:translateY(-1px);box-shadow:0 6px 16px -6px rgba(163,230,53,.45)}
button:active:not(:disabled){transform:translateY(0) scale(.97);box-shadow:none}button:disabled{background:#3a3945;color:#8a8794;cursor:default}
input:focus,select:focus{outline:none;border-color:var(--gold)}
progress{width:100%;accent-color:var(--lime)}
nav.top{display:flex;align-items:center;justify-content:space-between;padding:4px 0 20px;flex-wrap:wrap;gap:10px}
nav.top .brand{font-weight:800;font-size:20px}nav.top .links{display:flex;gap:16px;align-items:center;flex-wrap:wrap}
nav.top a.plain{color:var(--text);text-decoration:none;opacity:.85;transition:opacity .15s ease}nav.top a.plain:hover{opacity:1}
nav.top a.cta{background:var(--gold);color:#1a1300;padding:9px 16px;border-radius:9px;font-weight:700;text-decoration:none;transition:transform .12s ease}
nav.top a.cta:hover{transform:translateY(-1px)}
.hero{padding:26px 0 10px;position:relative}
.hero svg{filter:drop-shadow(0 0 28px rgba(242,194,48,.22))}
.hero h1{font-size:clamp(30px,7vw,38px);line-height:1.15;margin:0}.hero .g{color:var(--gold)}
.hero p{color:var(--muted);font-size:17px;margin-top:16px}
.hero .cta{margin-top:24px;display:flex;gap:12px;flex-wrap:wrap}
.hero .cta a{text-decoration:none;padding:13px 22px;border-radius:10px;font-weight:700}
.hero .cta .primary{background:var(--gold);color:#1a1300}.hero .cta .ghost{border:1px solid var(--border);color:var(--text)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:14px 0 22px}
.stat{background:var(--panel2);border:1px solid var(--border);border-radius:14px;padding:14px;transition:border-color .15s ease}
.stat:hover{border-color:#3d3a49}
.stat b{display:block;font-size:22px;color:var(--gold);font-weight:800}.stat span{color:var(--muted);font-size:12.5px}
main>section{background:var(--panel);border:1px solid var(--border);border-radius:16px;padding:18px;margin:14px 0;box-shadow:0 10px 24px -18px rgba(0,0,0,.6)}
main>section>h2{margin:0 0 12px;font-size:17px}
nav+h2,main>h1+div.stats+h2{margin-top:18px}
.link-card{background:var(--panel2);border:1px solid var(--border);border-radius:14px;padding:14px;margin:10px 0;transition:border-color .15s ease,transform .15s ease}
.link-card:hover{border-color:#3d3a49;transform:translateY(-1px)}
.link-card .name{font-weight:700}.link-card .url{display:block;color:var(--gold);font-size:13.5px;word-break:break-all;text-decoration:none;margin-top:4px}
.chips{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
.chip{background:#0c0c13;border:1px solid var(--border);border-radius:999px;padding:5px 11px;font-size:12.5px;color:var(--muted)}
.chip b{color:var(--text)}
</style><main>{% if error %}<p class="row">{{error}}</p>{% endif %}{% block body %}{% endblock %}<script>(()=>{const hs=[...document.querySelectorAll("main h2")];if(hs.length<2)return;
const nav=document.createElement("nav");nav.style.cssText="display:flex;gap:6px;overflow-x:auto;margin:12px 0";hs[0].before(nav);
const out=document.querySelector('form[action="/logout"],form[action="/admin/logout"]');
const tabs=hs.map((h,i)=>{const box=document.createElement("section");let n=h.nextSibling;h.before(box);box.append(h);
while(n&&n!==out&&n.nodeName!=="H2"&&n.nodeName!=="SCRIPT"){const next=n.nextSibling;box.append(n);n=next}
const b=document.createElement("button");b.type="button";b.textContent=h.textContent.startsWith("최근")?"통계":h.textContent;b.style.whiteSpace="nowrap";b.onclick=()=>show(i);nav.append(b);return[box,b]});
const key="tab:"+location.pathname;
function show(i){tabs.forEach(([box,b],j)=>{box.hidden=i!==j;b.style.opacity=i===j?1:.45});try{sessionStorage.setItem(key,i)}catch(e){}}
let start=0;try{start=+sessionStorage.getItem(key)||0}catch(e){}show(start<tabs.length?start:0)})()</script></main></html>"""
def t(body): return '{% extends "base" %}{% block body %}' + body + '{% endblock %}'
C = '<input type="hidden" name="csrf" value="{{csrf}}">'
TEMPLATES.update({"base": BASE,
"login": t('<h1>LootForge 관리자</h1><form method="post">'+C+'<input name="username" placeholder="아이디" required><input name="password" type="password" placeholder="비밀번호" required><button>로그인</button></form>'),
"password": t('<h1>비밀번호 변경</h1><form method="post">'+C+'<input name="password" type="password" placeholder="새 비밀번호 (10자 이상)" required><button>변경하기</button></form>'),
"admin": t('''<h1>관리자</h1>
<div class="stats"><div class="stat"><b>${{"%.4f"|format(gross)}}</b><span>총 수익</span></div><div class="stat"><b>${{"%.4f"|format(pub)}}</b><span>퍼블리셔 몫</span></div></div>
<h2>최근 14일 퍼블리셔 수익 (UTC)</h2><div style="display:flex;align-items:flex-end;gap:3px;height:120px">{% for d,v,h in bars %}<div title="{{d}} ${{v}}" style="flex:1;height:{{h}}%;min-height:2px;background:var(--gold);border-radius:3px 3px 0 0"></div>{% endfor %}</div><small>{{bars[0][0]}}부터 {{bars[-1][0]}}까지, 최고 ${{"%.4f"|format(bars|map(attribute="1")|max)}}</small>
<p><a href="/admin/payouts">출금 관리</a></p>
<h2>광고 등록</h2><form method="post" action="/admin/ads" enctype="multipart/form-data">'''+C+'''<input name="title" placeholder="광고 제목" required><input name="description" placeholder="설명" required>
<input name="url" type="url" placeholder="광고 URL (세션 자리에 {session_id})" required><input name="offer_id" placeholder="Offer ID (timer-1 타이머, view-1 사이트 안 광고)" required><input name="seconds" type="number" value="60" min="1" required><input name="countries" placeholder="허용 국가 (예: KR,US / 비우면 전체)"><select name="devices"><option value="">모든 기기</option><option value="mobile">모바일만</option><option value="desktop">PC만</option></select><label>이미지 (500KB 이하)<input name="image" type="file" accept="image/png,image/jpeg,image/webp"></label><button>광고 등록</button></form>
{% for a in ads %}<div class="link-card">{{a.title}}<br><div class="chips"><span class="chip"><b>{{a.offer_id}}</b></span><span class="chip">완료 <b>{{done.get(a.id,0)}}</b>회</span><span class="chip">{{"노출 중" if a.active else "꺼짐"}}</span></div>
<form style="margin-top:10px" method="post" action="/admin/ads/{{a.id}}/toggle">'''+C+'''<button>{{"끄기" if a.active else "켜기"}}</button></form><details><summary>수정</summary><form method="post" action="/admin/ads/{{a.id}}/edit" enctype="multipart/form-data">'''+C+'''<input name="title" value="{{a.title}}" required><input name="description" value="{{a.description}}" required><input name="url" type="url" value="{{a.url}}" required><input name="seconds" type="number" min="1" value="{{a.seconds}}" required><input name="countries" value="{{meta[a.id].countries if a.id in meta else ''}}" placeholder="허용 국가"><select name="devices">{% for val,label in [("","모든 기기"),("mobile","모바일만"),("desktop","PC만")] %}<option value="{{val}}" {{"selected" if a.id in meta and meta[a.id].devices==val}}>{{label}}</option>{% endfor %}</select><label>이미지 (500KB 이하)<input name="image" type="file" accept="image/png,image/jpeg,image/webp"></label><button>저장</button></form></details><form method="post" action="/admin/ads/{{a.id}}/delete"><input type="hidden" name="csrf" value="{{csrf}}"><label><input type="checkbox" required style="width:auto"> 삭제 확인</label> <button>삭제</button></form></div>{% else %}<p>등록한 광고가 없습니다.</p>{% endfor %}
<h2>ForgeLink 만들기</h2><form method="post" action="/admin/links">'''+C+'''<input name="name" placeholder="ForgeLink 이름" required><input name="target" type="url" placeholder="목적지 URL" required><input name="required" type="number" value="1" min="1" required><input name="countries" placeholder="허용 국가 (예: KR,US / 비우면 전체)"><select name="devices"><option value="">모든 기기</option><option value="mobile">모바일만</option><option value="desktop">PC만</option></select><button>ForgeLink 만들기</button></form>
{% for l in links %}<div class="link-card"><div class="name">{{l.name}}</div><a class="url" href="/l/{{l.slug}}">{{base}}l/{{l.slug}}</a><br><small>삭제는 만든 사람만 할 수 있습니다.</small>
<details style="margin-top:8px"><summary>🔑 코드 발급 (광고 시청 없이 통과)</summary><form method="post" action="/admin/links/{{l.id}}/codes">'''+C+'''<input name="count" type="number" value="1" min="1" max="20"><button>코드 발급</button></form></details></div>{% endfor %}
<form method="post" action="/admin/logout">'''+C+'''<button>로그아웃</button></form>'''),
"apikey": t('''<h1>{{"안티 바이패스 API 키" if kind=="antibypass" else "링크 API 키"}}</h1><p class="row">{{key}}</p><p>지금만 보입니다. 서버에만 보관하세요. 링크 API 키와 안티 바이패스 API 키는 서로 다른 키이며 바꿔 쓸 수 없습니다.</p>
{% if kind=="antibypass" %}<p class="row">POST {{base}}api/v1/verify<br>헤더 x-api-key, 본문 {"token": "lf_token 값"}</p>{% else %}<p class="row">GET/POST {{base}}api/v1/links<br>헤더 x-api-key</p>{% endif %}<a href="/dashboard">돌아가기</a>'''),
"codes": t('''<h1>발급된 코드</h1><p>지금만 보입니다. 광고 시청 없이 한 번 통과시키는 일회용 코드입니다.</p>{% for c in codes %}<div class="row">{{c}}</div>{% endfor %}<a href="{{back}}">돌아가기</a>'''),
"view": t('''<h1>{{ad.title}}</h1>{% if image %}<img src="/img/{{ad.id}}" alt="" style="width:100%">{% endif %}<p>{{ad.description}}</p><p><a href="{{ad.url}}" target="_blank" rel="noopener">광고주 사이트 보기</a></p>
<p class="row" id="st">{{"완료했습니다" if done else "화면을 켜 두세요"}}</p><a href="/l/{{slug}}">목록으로 돌아가기</a>
<script>const need={{ad.seconds}};let timer={{"null" if done else "true"}};if(timer)timer=setInterval(async()=>{if(document.hidden)return;const r=await fetch("/l/{{slug}}/beat/{{ad.id}}",{method:"POST",body:new URLSearchParams({csrf:"{{csrf}}"})});if(!r.ok)return;const d=await r.json();st.textContent=d.done?"완료했습니다":d.seconds+" / "+need+"초";if(d.done)clearInterval(timer)},5000)</script>'''),
"message": t('''<nav class="top"><a class="brand plain" href="/">LootForge</a><div class="links"><a class="plain" href="/login">{{L.nav_login}}</a><a class="cta" href="/signup">{{L.nav_signup}}</a></div></nav>
<p><a href="javascript:history.back()">{{L.retry}}</a></p>'''),
"locker": t('''<style>.box{background:var(--panel);border:1px solid var(--border);border-radius:22px;padding:16px}.head{display:flex;justify-content:space-between;align-items:center;gap:8px}
.head h1{margin:0;font-size:21px;line-height:1.3;color:var(--lime)}.stars{color:var(--gold);white-space:nowrap;font-weight:700}
.task{display:flex;gap:14px;align-items:center;margin:10px 0;padding:14px;border:1px solid var(--border);border-radius:14px;background:#17151f;color:var(--text);text-decoration:none}
.num{flex:0 0 46px;height:46px;border-radius:50%;background:var(--gold);color:#1a1300;display:flex;align-items:center;justify-content:center;font-weight:800;object-fit:cover}
.task b{display:block}.task small{display:block}.arrow{margin-left:auto;font-size:28px}.task.done{border-color:var(--lime)}.task.done .num{background:var(--lime);color:#0b1430}
.claim{width:100%;padding:18px;font-size:18px}.claim.locked{background:#26242f;color:#9b96a8}
.redeem{background:var(--panel);border:1px solid var(--border);border-radius:16px;padding:14px;margin-bottom:14px;display:flex;gap:12px;align-items:center}
.redeem svg{flex:0 0 34px;width:34px;height:34px}.redeem form{flex:1;display:flex;gap:8px}.redeem input{margin:0}.redeem button{white-space:nowrap}
.or-row{display:flex;align-items:center;gap:10px;color:var(--muted);font-size:12.5px;margin:10px 0}.or-row::before,.or-row::after{content:"";flex:1;height:1px;background:var(--border)}</style>
<div class="redeem"><svg viewBox="0 0 40 40"><circle cx="14" cy="20" r="8" fill="none" stroke="#f2c230" stroke-width="2.5"/><path d="M20 20h16M30 20v6M35 20v4" fill="none" stroke="#f2c230" stroke-width="2.5" stroke-linecap="round"/></svg>
<div style="flex:1"><div style="font-weight:700;margin-bottom:6px">{{L.redeem_label}}</div><form method="post" action="/l/{{slug}}/redeem" style="display:flex;gap:8px">'''+C+'''<input name="code" placeholder="{{L.redeem_ph}}" required><button>{{L.redeem_btn}}</button></form></div></div>
<div class="or-row">{{L.or_word}}</div>
<div class="box"><div class="head"><h1>{{L.tasks}}<br>{{L.to_continue}}</h1><span class="stars">{% for n in range(total) %}{{"★" if n < done|length else "☆"}}{% endfor %} {{done|length}} / {{total}}</span></div>
{% for a in ads %}<a class="task {{'done' if a.id in done}}" {% if a.id not in done %}href="/l/{{slug}}/go/{{a.id}}" target="_blank" rel="noopener"{% endif %}>
{% if a.id in imgs %}<img class="num" src="/img/{{a.id}}" alt="">{% else %}<span class="num">{{loop.index}}</span>{% endif %}
<span><b>{{a.title}}</b><small>{{a.description}}</small><small>⏱ ~{{a.seconds}} {{L.sec}}</small></span><span class="arrow">{{"✓" if a.id in done else "›"}}</span></a>{% endfor %}
<form method="post" action="/l/{{slug}}/claim">'''+C+'''<button class="claim {{'locked' if done|length < total}}">{{"🔒 " if done|length < total}}{{L.claim}}</button></form></div>
<script>let left=false;document.addEventListener("visibilitychange",()=>{if(document.hidden)left=true;else if(left)location.replace("/l/{{slug}}")})</script>''')})
TEMPLATES.update({
"landing": t('''<style>.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin:18px 0}
.card{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:16px;transition:border-color .15s ease,transform .15s ease}
.card:hover{border-color:#3d3a49;transform:translateY(-2px)}
.card .ic{width:36px;height:36px;margin-bottom:10px;display:block}.card h3{margin:0 0 6px;font-size:16px;color:var(--gold)}
.card p{margin:0;color:var(--muted);font-size:14px}.section{margin:34px 0}.section h2{font-size:22px;margin:0 0 6px}
.section p{color:var(--muted)}footer{margin-top:40px;padding-top:16px;border-top:1px solid var(--border);display:flex;justify-content:space-between;flex-wrap:wrap;gap:10px;color:var(--muted);font-size:13px}
footer a{margin-right:14px}</style>
<nav class="top"><a class="brand plain" href="/">LootForge</a><div class="links">
<a class="plain" href="/">{{L.nav_home}}</a><a class="plain" href="/login">{{L.nav_login}}</a><a class="cta" href="/signup">{{L.nav_signup}}</a></div></nav>
<div class="hero"><svg width="120" height="120" viewBox="0 0 120 120" style="margin-bottom:8px">
<circle cx="60" cy="60" r="56" fill="none" stroke="#2a2834" stroke-width="2"/>
<rect x="34" y="54" width="52" height="38" rx="8" fill="#17151f" stroke="#f2c230" stroke-width="2.5"/>
<path d="M44 54v-12a16 16 0 0 1 32 0v12" fill="none" stroke="#f2c230" stroke-width="5" stroke-linecap="round"/>
<circle cx="60" cy="70" r="6" fill="#a3e635"/><rect x="57" y="74" width="6" height="10" rx="2" fill="#a3e635"/>
</svg>
<h1>{{L.hero1}}<br><span class="g">{{L.hero2}}</span></h1><p>{{L.hero_sub}}</p>
<div class="cta"><a class="primary" href="/signup">{{L.nav_signup}}</a><a class="ghost" href="/login">{{L.btn_explore}}</a></div></div>
<div class="section"><h2>{{L.feat_title}}</h2><div class="grid">
<div class="card"><svg class="ic" viewBox="0 0 40 40"><rect x="7" y="7" width="26" height="26" rx="6" fill="none" stroke="#f2c230" stroke-width="2.5"/><circle cx="15" cy="15" r="2.6" fill="#f2c230"/><circle cx="25" cy="25" r="2.6" fill="#f2c230"/><circle cx="20" cy="20" r="2.6" fill="#a3e635"/></svg><h3>{{L.feat1_t}}</h3><p>{{L.feat1_d}}</p></div>
<div class="card"><svg class="ic" viewBox="0 0 40 40"><path d="M20 6 L33 12 V20 C33 28 27 33 20 35 C13 33 7 28 7 20 V12 Z" fill="none" stroke="#f2c230" stroke-width="2.5" stroke-linejoin="round"/><path d="M14 20l4 4 8-9" fill="none" stroke="#a3e635" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg><h3>{{L.feat2_t}}</h3><p>{{L.feat2_d}}</p></div>
<div class="card"><svg class="ic" viewBox="0 0 40 40"><circle cx="20" cy="20" r="14" fill="none" stroke="#f2c230" stroke-width="2.5"/><ellipse cx="20" cy="20" rx="6" ry="14" fill="none" stroke="#f2c230" stroke-width="2"/><path d="M6 20h28M8 13h24M8 27h24" fill="none" stroke="#f2c230" stroke-width="2"/></svg><h3>{{L.feat3_t}}</h3><p>{{L.feat3_d}}</p></div>
<div class="card"><svg class="ic" viewBox="0 0 40 40"><path d="M7 30 L15 20 L22 25 L33 10" fill="none" stroke="#a3e635" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/><path d="M25 10h8v8" fill="none" stroke="#a3e635" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg><h3>{{L.feat4_t}}</h3><p>{{L.feat4_d}}</p></div>
</div></div>
<div class="section"><h2>{{L.how_title}}</h2><p>{{L.how_body}}</p>
<div class="cta"><a class="primary" href="/signup">{{L.nav_signup}}</a></div></div>
<footer><div><a class="plain" href="/login">{{L.nav_login}}</a><a class="plain" href="/signup">{{L.nav_signup}}</a></div><div>{{L.footer_note}}</div></footer>'''),
"auth": t('''<nav class="top"><a class="brand plain" href="/">LootForge</a><div class="links"><a class="plain" href="/">{{L.nav_home}}</a></div></nav>
<h1>{{title}}</h1><form method="post" action="{{action}}">'''+C+'''<input name="email" type="email" placeholder="{{L.email}}" required><input name="password" type="password" placeholder="{{L.password}}" required><button>{{title}}</button></form>'''),
"dash": t('''<h1>내 대시보드</h1>
<div class="stats"><div class="stat"><b>${{"%.4f"|format(earned)}}</b><span>확정 수익</span></div><div class="stat"><b>${{"%.4f"|format(free)}}</b><span>출금 가능</span></div></div>
<h2>최근 14일 퍼블리셔 수익 (UTC)</h2><div style="display:flex;align-items:flex-end;gap:3px;height:120px">{% for d,v,h in bars %}<div title="{{d}} ${{v}}" style="flex:1;height:{{h}}%;min-height:2px;background:var(--gold);border-radius:3px 3px 0 0"></div>{% endfor %}</div><small>{{bars[0][0]}}부터 {{bars[-1][0]}}까지, 최고 ${{"%.4f"|format(bars|map(attribute="1")|max)}}</small>
<h2>ForgeLink 만들기</h2><form method="post" action="/dashboard/links">'''+C+'''<input name="name" placeholder="ForgeLink 이름" required><input name="target" type="url" placeholder="목적지 URL" required><input name="required" type="number" value="1" min="1" max="10" required><input name="countries" placeholder="허용 국가 (예: KR,US / 비우면 전체)"><select name="devices"><option value="">모든 기기</option><option value="mobile">모바일만</option><option value="desktop">PC만</option></select><button>ForgeLink 만들기</button></form>
{% for l,v,d,m in rows %}<div class="link-card"><div class="name">{{l.name}}</div><a class="url" href="/l/{{l.slug}}">{{base}}l/{{l.slug}}</a>
<div class="chips"><span class="chip">방문 <b>{{v}}</b></span><span class="chip">완료 <b>{{d}}</b></span><span class="chip">전환율 <b>{{(100*d/(v*l.required))|round(1) if v else 0}}%</b></span><span class="chip">수익 <b>${{"%.4f"|format(m)}}</b></span></div>
<details style="margin-top:8px"><summary>🔑 코드 발급 (광고 시청 없이 통과)</summary><form method="post" action="/dashboard/links/{{l.id}}/codes">'''+C+'''<input name="count" type="number" value="1" min="1" max="20"><button>코드 발급</button></form></details>
<form style="margin-top:10px" method="post" action="/dashboard/links/{{l.id}}/delete"><input type="hidden" name="csrf" value="{{csrf}}"><label><input type="checkbox" required style="width:auto"> 삭제 확인</label> <button>ForgeLink 삭제</button></form></div>{% else %}<p>첫 ForgeLink를 만들어 보세요.</p>{% endfor %}
<h2>출금</h2><form method="post" action="/dashboard/payouts">'''+C+'''<input name="method" placeholder="받을 방법 (예: PayPal 이메일)" required><button {{"disabled" if free < 5}}>전액 출금 신청 (최소 $5)</button></form>
{% for p in payouts %}<div class="chips" style="margin-top:8px"><span class="chip"><b>${{"%.2f"|format(p.micros/1e6)}}</b></span><span class="chip">{{status[p.status]}}</span></div>{% endfor %}
<h2>링크 API 키</h2><p>GET/POST {{base}}api/v1/links — ForgeLink 생성/조회 (헤더 x-api-key)</p><form method="post" action="/dashboard/apikey">'''+C+'''<button>링크 API 키 새로 발급</button></form>
<h2>안티 바이패스 API 키</h2><p>목적지 서버에서 잠금 통과 여부를 확인할 때 씁니다. 링크 API 키와는 다른 키입니다.</p><form method="post" action="/dashboard/antibypass-key">'''+C+'''<button>안티 바이패스 API 키 새로 발급</button></form>
<form method="post" action="/logout">'''+C+'<button>로그아웃</button></form>'),
"payouts": t('''<h1>출금 관리</h1><p><a href="/admin">관리자 홈</a></p>{% for p,email in rows %}<div class="row">{{email}}: ${{"%.2f"|format(p.micros/1e6)}}<br><small>{{p.method}}, {{status[p.status]}}</small>
{% for act,label in [("approved","승인"),("paid","지급 완료 처리"),("rejected","거절")] %}{% if (p.status=="pending" and act!="paid") or (p.status=="approved" and act!="approved") %}<form method="post" action="/admin/payouts/{{p.id}}/{{act}}">'''+C+'''<button>{{label}}</button></form>{% endif %}{% endfor %}</div>{% else %}<p>신청이 없습니다.</p>{% endfor %}''')})
