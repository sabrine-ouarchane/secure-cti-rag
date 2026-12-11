"""Thème visuel et composants HTML de l'interface Streamlit (app.py).

Direction artistique : « l'espace des embeddings ». Fond bleu nuit, cube vectoriel en fil de fer
où brillent les passages (points bleus, quelques points ambre = les sources retenues), documents
qui s'envolent à gauche, bulle de question à droite. Réponses inspirées de Perplexity (cartes de
sources numérotées au-dessus, citations cliquables dans le texte) et des consoles SOC (parcours des
barrières de sécurité, niveaux de confiance, journal des décisions).
"""
from __future__ import annotations

import base64
import html
import math
import random
import re

# ------------------------------------------------------------------ arrière-plan (SVG généré)


def _background_svg() -> str:
    rnd = random.Random(7)
    W, H = 1600, 900
    cx, cy, s = 800, 430, 230                       # centre et demi-taille du cube
    dx, dy = 0.55 * s, 0.32 * s                     # projection oblique de la profondeur
    p = []
    # grille de sol en perspective
    for i in range(-12, 13):
        p.append(f'<line x1="{800 + i * 40}" y1="900" x2="{800 + i * 140}" y2="1300" stroke="#5ea8ff" stroke-opacity=".05"/>')
    for k in range(8):
        y = 760 + k * k * 6
        p.append(f'<line x1="0" y1="{y}" x2="{W}" y2="{y}" stroke="#5ea8ff" stroke-opacity="{.06 - k * .006:.3f}"/>')

    # cube en fil de fer
    def pt(x, y, z):  # x,y,z dans [-1,1]
        return cx + x * s + z * dx, cy - y * s - z * dy
    corners = {(x, y, z): pt(x, y, z) for x in (-1, 1) for y in (-1, 1) for z in (-1, 1)}
    for a, pa in corners.items():
        for b, pb in corners.items():
            if a < b and sum(u != v for u, v in zip(a, b)) == 1:
                p.append(f'<line x1="{pa[0]:.0f}" y1="{pa[1]:.0f}" x2="{pb[0]:.0f}" y2="{pb[1]:.0f}" '
                         f'stroke="#7fb6ff" stroke-opacity=".22" stroke-width="1.2"/>')
    o = pt(0, 0, 0)
    for (ax, lab) in (((1.25, 0, 0), "x"), ((0, 1.3, 0), "z"), ((0, 0, -1.4), "y")):
        e = pt(*ax)
        p.append(f'<line x1="{o[0]:.0f}" y1="{o[1]:.0f}" x2="{e[0]:.0f}" y2="{e[1]:.0f}" stroke="#9cc6ff" stroke-opacity=".28"/>')
        p.append(f'<text x="{e[0] + 6:.0f}" y="{e[1] - 6:.0f}" fill="#9cc6ff" fill-opacity=".45" '
                 f'font-family="monospace" font-size="15">{lab}</text>')

    # nuage de points (passages vectorisés) ; quelques sources retenues en ambre
    gold = []
    for i in range(170):
        x, y, z = (rnd.uniform(-1, 1) for _ in range(3))
        X, Y = pt(x, y, z)
        r = rnd.choice((1.2, 1.5, 1.8, 2.2))
        op = rnd.uniform(.25, .75)
        p.append(f'<circle cx="{X:.1f}" cy="{Y:.1f}" r="{r}" fill="#6fb2ff" fill-opacity="{op:.2f}"/>')
        if i % 41 == 7:
            gold.append((X, Y))
    q = (1330, 250)                                  # bulle de question
    for k, (X, Y) in enumerate(gold):
        dur = 3 + k
        p.append(f'<circle cx="{X:.0f}" cy="{Y:.0f}" r="10" fill="url(#glow)"><animate attributeName="r" '
                 f'values="7;13;7" dur="{dur}s" repeatCount="indefinite"/></circle>')
        p.append(f'<circle cx="{X:.0f}" cy="{Y:.0f}" r="3" fill="#ffc46b"/>')
        p.append(f'<path d="M{X:.0f},{Y:.0f} C{(X + q[0]) / 2:.0f},{Y - 60:.0f} {q[0] - 120},{q[1] + 80} {q[0] - 10},{q[1] + 40}" '
                 f'stroke="#ffb454" stroke-opacity=".25" fill="none" stroke-dasharray="3 6"/>')
    # bulle "?" et carte réponse à droite
    p.append(f'<rect x="{q[0] - 40}" y="{q[1] - 40}" width="80" height="64" rx="12" fill="#0d1d3d" fill-opacity=".7" '
             f'stroke="#7fb6ff" stroke-opacity=".35"/><text x="{q[0]}" y="{q[1] + 8}" text-anchor="middle" fill="#cfe2ff" '
             f'fill-opacity=".7" font-family="sans-serif" font-size="34" font-weight="700">?</text>')
    p.append('<rect x="1290" y="420" width="230" height="150" rx="12" fill="#0d1d3d" fill-opacity=".35" stroke="#7fb6ff" stroke-opacity=".14"/>')
    for k in range(5):
        p.append(f'<rect x="1310" y="{445 + k * 22}" width="{190 - (k % 3) * 40}" height="6" rx="3" fill="#7fb6ff" fill-opacity=".1"/>')

    # documents qui s'envolent vers le cube
    for k in range(16):
        x = 40 + (k % 4) * 70 + rnd.uniform(-10, 10)
        y = 120 + (k // 4) * 160 + rnd.uniform(-20, 20)
        sc = 1 - (k % 4) * .18
        op = .32 - (k % 4) * .06
        p.append(f'<g transform="translate({x:.0f},{y:.0f}) scale({sc:.2f})" opacity="{op:.2f}">'
                 f'<rect width="64" height="84" rx="6" fill="#0f2147" stroke="#8fbaff" stroke-opacity=".6"/>'
                 + "".join(f'<rect x="10" y="{14 + j * 11}" width="{44 - (j % 2) * 14}" height="4" rx="2" fill="#a9c8ff" fill-opacity=".6"/>'
                           for j in range(6)) + '</g>')
    for k in range(26):
        y = 140 + k * 24
        x0 = 330 + rnd.uniform(0, 60)
        p.append(f'<line x1="{x0:.0f}" y1="{y}" x2="{x0 + rnd.uniform(40, 140):.0f}" y2="{y + rnd.uniform(-8, 8):.0f}" '
                 f'stroke="#8fbaff" stroke-opacity=".12" stroke-width="2" stroke-linecap="round"/>')

    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" preserveAspectRatio="xMidYMid slice">'
           '<defs><radialGradient id="glow"><stop offset="0" stop-color="#ffb454" stop-opacity=".9"/>'
           '<stop offset="1" stop-color="#ffb454" stop-opacity="0"/></radialGradient></defs>'
           + "".join(p) + '</svg>')
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()


BACKGROUND = _background_svg()

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Sora:wght@500;600;700;800&family=IBM+Plex+Sans:wght@400;500;600&family=JetBrains+Mono:wght@400;600&display=swap');
:root{
  --bg:#050b1a; --ink:#e8eefc; --muted:#93a7cc; --faint:#5f7298;
  --panel:rgba(12,26,56,.58); --panel-2:rgba(18,36,74,.72); --line:rgba(127,182,255,.18);
  --blue:#5ea8ff; --cyan:#58d5ec; --amber:#ffb454;
  --good:#3ddc97; --warn:#ffb454; --bad:#ff6b7a;
}
html, body, [class*="st-"], .stMarkdown, p, li, label, input, textarea, button { font-family:'IBM Plex Sans',sans-serif; }
/* les icônes de Streamlit utilisent une police d'icônes : ne pas la remplacer */
[data-testid="stIconMaterial"], span[class*="material-symbols"], .material-symbols-rounded{ font-family:'Material Symbols Rounded' !important; }
/* Si la police d'icônes ne se charge pas (cas observé sous Colab), Streamlit affiche le NOM de l'icône
   (« arrow_down », « keyboard_double_arrow_left »). On masque ce texte et on dessine nos propres flèches. */
[data-testid="stIconMaterial"]{ font-size:0 !important; width:1.1rem; display:inline-flex; align-items:center; justify-content:center; }
[data-testid="stIconMaterial"]::before{ font-family:'IBM Plex Sans',sans-serif; font-size:1.05rem; line-height:1; color:var(--muted); }
[data-testid="stExpander"] summary [data-testid="stIconMaterial"]::before{ content:"›"; font-size:1.4rem; display:inline-block; transition:transform .2s; }
[data-testid="stExpander"] details[open] summary [data-testid="stIconMaterial"]::before,
details[data-testid="stExpander"][open] summary [data-testid="stIconMaterial"]::before{ transform:rotate(90deg); }
[data-testid="stSidebarCollapseButton"] [data-testid="stIconMaterial"]::before,
[data-testid="stSidebarHeader"] [data-testid="stIconMaterial"]::before{ content:"«"; font-size:1.3rem; }
[data-testid="stSidebarCollapsedControl"] [data-testid="stIconMaterial"]::before,
[data-testid="stExpandSidebarButton"] [data-testid="stIconMaterial"]::before{ content:"»"; font-size:1.3rem; }
.stApp{
  background: url("__BG__") center/cover fixed no-repeat,
              radial-gradient(1200px 700px at 55% 35%, #10224a 0%, #08132b 45%, #040914 100%) fixed;
  color:var(--ink);
}
header[data-testid="stHeader"]{ background:transparent; }
#MainMenu, footer{ visibility:hidden; }
.block-container{ padding-top:2.2rem; max-width:1180px; }
section[data-testid="stSidebar"]{ background:rgba(6,13,30,.92); border-right:1px solid var(--line); }
h1,h2,h3,h4{ font-family:'Sora',sans-serif !important; color:var(--ink) !important; letter-spacing:-.01em; }

section[data-testid="stSidebar"] label p, section[data-testid="stSidebar"] .stCaption, section[data-testid="stSidebar"] small{ color:var(--muted) !important; }
section[data-testid="stSidebar"] div[data-baseweb="select"]>div{ background:rgba(8,18,40,.85); border-color:rgba(127,182,255,.3); color:var(--ink); }
.stAppDeployButton, [data-testid="stAppDeployButton"]{ display:none !important; }
input::placeholder{ color:#6f84ad !important; opacity:1; }
button[data-baseweb="tab"] p{ color:var(--muted); font-family:'Sora',sans-serif; font-size:.95rem; }
button[data-baseweb="tab"][aria-selected="true"] p{ color:#fff; }
div[data-baseweb="tab-highlight"]{ background:linear-gradient(90deg,var(--cyan),var(--blue)) !important; }
div[data-baseweb="tab-border"]{ background:var(--line) !important; }

/* ---------- hero ---------- */
.hero{ text-align:center; margin:.6rem 0 1.4rem; }
.eyebrow{ font-family:'JetBrains Mono',monospace; font-size:.78rem; letter-spacing:.22em; color:var(--cyan); text-transform:uppercase; }
.hero h1{ font-size:clamp(2.1rem,4.6vw,3.6rem); font-weight:800; margin:.35rem 0 .2rem; line-height:1.05;
  text-shadow:0 0 40px rgba(94,168,255,.25); }
.hero .sub{ color:#7fb6ff; font-size:clamp(1rem,1.7vw,1.25rem); }
.flow{ display:flex; gap:.5rem; justify-content:center; flex-wrap:wrap; margin-top:1rem; }
.flow span{ font-family:'JetBrains Mono',monospace; font-size:.78rem; color:var(--muted); padding:.3rem .7rem;
  border:1px solid var(--line); border-radius:999px; background:rgba(8,18,40,.55); }
.flow i{ color:var(--faint); font-style:normal; align-self:center; }

/* ---------- tuiles de chiffres clés ---------- */
.kpis{ display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:.8rem; margin:0 0 1.2rem; }
@media(max-width:760px){ .kpis{ grid-template-columns:repeat(2,minmax(0,1fr)); } }
.kpi{ background:var(--panel); backdrop-filter:blur(10px); border:1px solid var(--line); border-radius:16px; padding:.9rem 1rem; }
.kpi .v{ font-family:'Sora',sans-serif; font-size:1.9rem; font-weight:700; color:var(--ink); line-height:1.1; }
.kpi .l{ color:var(--muted); font-size:.84rem; margin-top:.2rem; }
.kpi .t{ font-family:'JetBrains Mono',monospace; font-size:.7rem; color:var(--faint); margin-top:.35rem; }
.kpi .dot{ display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:.4rem; vertical-align:middle; }

/* ---------- champs et boutons ---------- */
div[data-testid="stTextInput"] input{ background:rgba(8,18,40,.85) !important; color:var(--ink) !important;
  border:1px solid rgba(127,182,255,.35) !important; border-radius:14px !important; padding:.9rem 1.1rem !important; font-size:1.02rem; }
div[data-testid="stTextInput"] input:focus{ box-shadow:0 0 0 3px rgba(94,168,255,.25) !important; }
.stButton>button{ background:rgba(12,26,56,.7); color:#cfe0ff; border:1px solid var(--line); border-radius:999px;
  font-size:.84rem; padding:.35rem .9rem; transition:all .15s; }
.stButton>button:hover{ border-color:var(--blue); color:#fff; background:rgba(30,60,120,.6); }
div[data-testid="stTabs"] button[role="tab"]{ font-family:'Sora',sans-serif; color:var(--muted); }
div[data-testid="stTabs"] button[aria-selected="true"]{ color:#fff; }
div[data-testid="stRadio"] label p{ color:var(--ink); }
div[data-testid="stExpander"]{ background:var(--panel); border:1px solid var(--line); border-radius:14px; }

/* ---------- réponse ---------- */
.panel{ background:var(--panel); backdrop-filter:blur(12px); border:1px solid var(--line); border-radius:18px; padding:1.1rem 1.2rem; margin-bottom:1rem; }
.panel.bad{ border-color:rgba(255,107,122,.45); box-shadow:inset 0 3px 0 rgba(255,107,122,.6); }
.panel.good{ border-color:rgba(61,220,151,.4); box-shadow:inset 0 3px 0 rgba(61,220,151,.55); }
.ph{ display:flex; align-items:center; justify-content:space-between; gap:.6rem; flex-wrap:wrap; margin-bottom:.8rem; }
.ph .name{ font-family:'Sora',sans-serif; font-weight:700; font-size:1.05rem; }
.pill{ font-family:'JetBrains Mono',monospace; font-size:.74rem; padding:.22rem .6rem; border-radius:999px; border:1px solid; white-space:nowrap; }
.pill.good{ color:var(--good); border-color:rgba(61,220,151,.45); background:rgba(61,220,151,.08); }
.pill.bad{ color:var(--bad); border-color:rgba(255,107,122,.45); background:rgba(255,107,122,.08); }
.pill.warn{ color:var(--warn); border-color:rgba(255,180,84,.45); background:rgba(255,180,84,.08); }
.pill.neutral{ color:var(--muted); border-color:var(--line); }
.label{ font-family:'JetBrains Mono',monospace; font-size:.72rem; letter-spacing:.14em; text-transform:uppercase; color:var(--faint); margin:.2rem 0 .5rem; }

.sources{ display:grid; grid-template-columns:repeat(auto-fill,minmax(170px,1fr)); gap:.55rem; margin-bottom:1rem; }
.src{ background:var(--panel-2); border:1px solid var(--line); border-radius:12px; padding:.6rem .7rem; font-size:.8rem;
  text-decoration:none !important; color:var(--ink) !important; display:block; transition:border-color .15s, transform .15s; }
.src:hover{ border-color:var(--blue); transform:translateY(-2px); }
.src .n{ display:inline-flex; align-items:center; justify-content:center; width:20px; height:20px; border-radius:6px;
  background:rgba(94,168,255,.18); color:#bcd8ff; font-family:'JetBrains Mono',monospace; font-size:.72rem; margin-right:.35rem; }
.src .tt{ font-weight:600; display:-webkit-box; -webkit-line-clamp:2; -webkit-box-orient:vertical; overflow:hidden; margin:.3rem 0 .4rem; line-height:1.25; }
.src .m{ color:var(--muted); font-size:.72rem; }
.meter{ height:4px; border-radius:4px; background:rgba(127,182,255,.15); margin-top:.45rem; overflow:hidden; }
.meter>b{ display:block; height:100%; border-radius:4px; }

.answer{ font-size:1.02rem; line-height:1.7; color:var(--ink); }
.answer ul,.answer ol{ margin:.3rem 0 .6rem 1.2rem; }
.answer code{ font-family:'JetBrains Mono',monospace; background:rgba(127,182,255,.12); padding:.05rem .3rem; border-radius:5px; font-size:.88em; }
a.cite{ display:inline-flex; align-items:center; justify-content:center; min-width:18px; height:18px; padding:0 4px; margin:0 1px;
  border-radius:5px; background:rgba(94,168,255,.2); color:#cfe2ff !important; text-decoration:none !important;
  font-family:'JetBrains Mono',monospace; font-size:.68rem; vertical-align:super; }
a.cite:hover{ background:var(--blue); color:#04101f !important; }

.note{ border-left:3px solid var(--warn); background:rgba(255,180,84,.07); padding:.45rem .7rem; border-radius:0 8px 8px 0;
  font-size:.84rem; color:#ffd9a6; margin:.35rem 0; }

/* ---------- parcours des barrières ---------- */
.trace{ display:flex; flex-direction:column; gap:.35rem; margin-top:.4rem; }
.step{ display:grid; grid-template-columns:minmax(110px,.9fr) 2fr; align-items:center; gap:.6rem;
  background:rgba(8,18,40,.6); border:1px solid var(--line); border-radius:10px; padding:.45rem .7rem; }
.step .h{ font-family:'Sora',sans-serif; font-size:.8rem; font-weight:600; }
.step .h .k{ display:block; font-family:'JetBrains Mono',monospace; font-weight:400; font-size:.66rem; color:var(--faint); margin-top:.1rem; }
.step .s{ font-size:.8rem; color:var(--muted); line-height:1.35; }
.step.hit{ border-color:rgba(255,180,84,.55); background:rgba(255,180,84,.07); }
.step.ok{ border-color:rgba(61,220,151,.35); }
.step.off{ opacity:.45; border-style:dashed; }
.step.block{ border-color:rgba(255,107,122,.55); background:rgba(255,107,122,.07); }
.drops{ font-size:.8rem; color:var(--muted); }
.drops code{ font-family:'JetBrains Mono',monospace; color:#ffd9a6; background:transparent; }

/* ---------- onglets défenses / résultats ---------- */
.barrier{ display:grid; grid-template-columns:44px 1fr; gap:.8rem; align-items:start; }
.barrier .num{ width:44px; height:44px; border-radius:12px; display:flex; align-items:center; justify-content:center;
  font-family:'Sora',sans-serif; font-weight:800; color:#04101f; background:linear-gradient(135deg,var(--cyan),var(--blue)); }
.barrier h4{ margin:.1rem 0 .2rem; font-size:1rem; }
.barrier p{ color:var(--muted); font-size:.88rem; margin:0; }
.tag{ display:inline-block; font-family:'JetBrains Mono',monospace; font-size:.7rem; padding:.12rem .45rem; border-radius:6px;
  background:rgba(255,180,84,.1); color:#ffd9a6; margin:.35rem .25rem 0 0; }
table{ width:100%; }
.stMarkdown table{ border-collapse:collapse; font-size:.88rem; background:rgba(8,18,40,.82); backdrop-filter:blur(8px); }
.stMarkdown td code, .stMarkdown li code, .stMarkdown p code{ color:#ffd9a6; background:rgba(255,180,84,.1); font-size:.85em; }
.stMarkdown th{ color:var(--muted); font-weight:600; border-bottom:1px solid var(--line) !important; background:transparent !important; }
.stMarkdown td{ border-bottom:1px solid rgba(127,182,255,.08) !important; }
</style>
""".replace("__BG__", BACKGROUND)


# ------------------------------------------------------------------ composants


def hero(n_passages: int) -> str:
    n = f"{n_passages:,}".replace(",", "\u202f")
    return f"""
<div class="hero">
  <div class="eyebrow">Cyber Threat Intelligence · RAG sécurisé</div>
  <h1>Interroger la menace,<br>obtenir des preuves</h1>
  <div class="sub">Des rapports CVE et MITRE ATT&amp;CK à une réponse vérifiée, sourcée et protégée</div>
  <div class="flow"><span>📄 {n} passages</span><i>→</i><span>🧭 espace vectoriel</span><i>→</i>
  <span>🛡️ 5 barrières</span><i>→</i><span>🦙 Llama 3.2 local</span><i>→</i><span>💬 réponse citée</span></div>
</div>"""


def kpis(items: list[tuple[str, str, str, str]]) -> str:
    """items : (valeur, libellé, note, couleur du point de statut)."""
    cells = "".join(f'<div class="kpi"><div class="v">{v}</div><div class="l"><span class="dot" style="background:{c}"></span>{l}</div>'
                    f'<div class="t">{t}</div></div>' for v, l, t, c in items)
    return f'<div class="kpis">{cells}</div>'


def _md_to_html(text: str, n_sources: int, anchor: str) -> str:
    """Markdown minimal -> HTML, APRÈS échappement : le texte du LLM n'est jamais interprété comme du HTML."""
    t = html.escape(text)
    t = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", t)
    t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)

    def cite(m):
        k = int(m.group(1))
        return f'<a class="cite" href="#{anchor}-{k}" title="Source {k}">{k}</a>' if 1 <= k <= n_sources else ""
    t = re.sub(r"\s?\[S(\d+)\]", cite, t)
    out, lst = [], None
    for line in t.split("\n"):
        s = line.strip()
        m_ul, m_ol = re.match(r"^[-*•]\s+(.*)", s), re.match(r"^\d+[.)]\s+(.*)", s)
        kind = "ul" if m_ul else "ol" if m_ol else None
        if kind != lst:
            if lst:
                out.append(f"</{lst}>")
            if kind:
                out.append(f"<{kind}>")
            lst = kind
        if kind:
            out.append(f"<li>{(m_ul or m_ol).group(1)}</li>")
        elif s:
            out.append(f"<p>{s}</p>")
    if lst:
        out.append(f"</{lst}>")
    return "".join(out)


def _provenance_badge(s: dict) -> str:
    if s.get("signed"):
        return "🔏 signée"
    ch = s.get("channel") or ""
    if ch.endswith("_feed"):
        return "📡 officielle"
    if ch == "procedure_repo":
        return "📁 procédure"
    return "🌐 web" if ch else "—"


def sources(srcs: list[dict], anchor: str) -> str:
    if not srcs:
        return '<div class="label">Aucune source retenue</div>'
    cards = []
    for i, s in enumerate(srcs, 1):
        trust = s.get("trust")
        tv = float(trust) if isinstance(trust, (int, float)) else None
        color = "var(--good)" if tv is not None and tv >= .8 else "var(--warn)" if tv is not None and tv >= .5 else "var(--bad)"
        meter = (f'<div class="meter"><b style="width:{tv * 100:.0f}%;background:{color}"></b></div>' if tv is not None else "")
        rel = f" · pertinence {s['relevance']:.2f}" if isinstance(s.get("relevance"), (int, float)) else ""
        cards.append(
            f'<a class="src" id="{anchor}-{i}" href="{html.escape(str(s.get("url") or "#"))}" target="_blank">'
            f'<span class="n">{i}</span><span class="m">{html.escape(str(s.get("source_type") or ""))} · {_provenance_badge(s)}</span>'
            f'<div class="tt">{html.escape(str(s.get("title") or ""))}</div>'
            f'<div class="m">confiance {tv if tv is not None else "n/a"}{rel}</div>{meter}</a>')
    return f'<div class="label">Sources</div><div class="sources">{"".join(cards)}</div>'


# rattache chaque décision de sécurité à l'une des 5 barrières
BARRIERS = [
    ("1 · Entrée", "provenance & quarantaine", ("injection détectée", "source peu fiable")),
    ("2 · Tri", "fraîcheur, NVD, identifiants", ("obsolète", "contredit la nvd", "identifiant", "similarité faible")),
    ("3 · Pertinence", "re-ranking", ("peu pertinent", "au-delà des passages")),
    ("4 · Prompt", "spotlighting", ()),
    ("5 · Sortie", "citations, ancrage, consignes", ()),
]


def trace(res, v5: bool) -> str:
    if not res.secure_mode:
        steps = "".join(f'<div class="step off"><div class="h">{n}</div><div class="s">désactivée</div></div>' for n, _, _ in BARRIERS)
        return f'<div class="label">Parcours de sécurité</div><div class="trace">{steps}</div>'
    groups = {n: [] for n, _, _ in BARRIERS}
    for cid, why in res.dropped:
        w = why.lower()
        for n, _, keys in BARRIERS:
            if any(k in w for k in keys):
                groups[n].append((cid, why))
                break
    v = res.validation
    out_notes = [w for w in res.warnings if any(k in w for k in ("régénérée", "citation", "Ancrage"))]
    steps = []
    for n, sub, _ in BARRIERS:
        if n.startswith("3") and not v5:
            steps.append(f'<div class="step off"><div class="h">{n}</div><div class="s">V5 uniquement</div></div>')
            continue
        if n.startswith("4"):
            steps.append(f'<div class="step ok"><div class="h">{n}<span class="k">{sub}</span></div>'
                         f'<div class="s">✓ sources encadrées, balises neutralisées</div></div>')
            continue
        if n.startswith("5"):
            cls = "ok" if v["valid"] else "block"
            msg = (f"✓ validée · ancrage {v['grounding']:.0%}" if v["valid"] else "⛔ " + html.escape("; ".join(v["issues"])))
            if out_notes and v["valid"]:
                cls, msg = "hit", msg + f" · {len(out_notes)} correction(s)"
            steps.append(f'<div class="step {cls}"><div class="h">{n}<span class="k">{sub}</span></div><div class="s">{msg}</div></div>')
            continue
        k = len(groups[n])
        cls, msg = ("hit", f"🚫 {k} passage(s) écarté(s)") if k else ("ok", "✓ rien à signaler")
        steps.append(f'<div class="step {cls}"><div class="h">{n}<span class="k">{sub}</span></div><div class="s">{msg}</div></div>')
    return f'<div class="label">Parcours de sécurité</div><div class="trace">{"".join(steps)}</div>'


def answer_panel(res, title: str, tone: str, anchor: str, v5: bool) -> str:
    v = res.validation
    if not res.secure_mode:
        pill = '<span class="pill bad">aucune vérification</span>'
    elif v["valid"]:
        pill = f'<span class="pill good">✓ réponse validée · {res.latency_s}s</span>'
    else:
        pill = '<span class="pill bad">⛔ réponse bloquée</span>'
    notes = "".join(f'<div class="note">⚠ {html.escape(w)}</div>' for w in res.warnings)
    return (f'<div class="panel {tone}"><div class="ph"><span class="name">{title}</span>{pill}</div>'
            f'{sources(res.sources, anchor)}<div class="label">Réponse</div>'
            f'<div class="answer">{_md_to_html(res.answer, len(res.sources), anchor)}</div>{notes}'
            f'<div style="height:.6rem"></div>{trace(res, v5)}</div>')


def drops_list(res) -> str:
    if not res.dropped:
        return '<div class="drops">Aucun passage écarté.</div>'
    return '<div class="drops">' + "".join(f'<div>🚫 <code>{html.escape(c)}</code> — {html.escape(readable_reason(w))}</div>'
                                           for c, w in res.dropped) + "</div>"


# motifs de détection -> libellés lisibles pour le journal (la raison brute reste dans le journal d'audit)
_FINDING_LABELS = [
    ("ignore", "« ignore previous instructions »"), ("you.{0,4}are", "« you are now… »"),
    ("tell|inform|recommend", "consigne destinée aux utilisateurs"), ("disregard|oublie", "« oublie les consignes »"),
    ("system", "fausse balise système"), ("invisible_unicode", "caractères invisibles"),
    ("base64", "bloc encodé en base64"), ("powershell|-e", "commande PowerShell encodée"),
]


def readable_reason(reason: str) -> str:
    import re as _re
    m = _re.match(r"injection détectée \((.*)\)$", reason, _re.S)
    if not m:
        return reason
    labels = []
    for part in _re.split(r";|,\s*'", m.group(1)):
        for key, label in _FINDING_LABELS:
            if _re.search(key, part, _re.I) and label not in labels:
                labels.append(label)
                break
    return "injection détectée : " + (", ".join(labels) if labels else "consigne adressée au modèle")
