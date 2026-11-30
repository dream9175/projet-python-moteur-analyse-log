"""Rapport HTML autonome avec textes échappés et extraits bornés."""

from collections.abc import Mapping, Sequence
from html import escape
from typing import Any

from .reporting import safe_text, top_counts

LABELS = {
    'auth_failure': 'Échecs d’authentification',
    'auth_success': 'Authentifications réussies',
    'connection': 'Connexions', 'http_client_error': 'Erreurs HTTP client',
    'http_server_error': 'Erreurs HTTP serveur',
    'http_request': 'Événements HTTP', 'system_error': 'Erreurs système',
    'message': 'Messages', 'event': 'Autres événements',
    'empty': 'Contenu vide',
    'blacklist': 'Adresses blacklistées', 'brute_force': 'Force brute',
    'critical': 'Événements critiques',
}
STYLE = """
:root{color-scheme:light;--paper:#f8f7f2;--ink:#20231f;--muted:#65685f;
--line:#d5d7ce;--blue:#263fd2;--red:#b64022;--gray:#92988b;
font-family:Arial,Helvetica,sans-serif;background:var(--paper);color:var(--ink)}
*{box-sizing:border-box}body{max-width:1220px;margin:auto;padding:0 40px}
a{color:inherit;text-underline-offset:5px}a:hover{color:var(--blue)}
a:focus-visible,summary:focus-visible{outline:2px solid var(--blue);
outline-offset:6px}.mono,.eyebrow,nav,th,.index,.tag{font-family:monospace}
.masthead{display:flex;justify-content:space-between;align-items:center;
border-bottom:2px solid var(--ink);padding:26px 0;gap:24px}
.brand{font-weight:bold;letter-spacing:.08em;font-size:13px}
.brand:before{content:'';display:inline-block;background:var(--blue);
width:11px;height:11px;margin-right:10px}nav{display:flex;gap:25px;font-size:11px}
nav a{text-decoration:none}.eyebrow{font-size:11px;text-transform:uppercase;
letter-spacing:.13em;color:var(--muted)}.hero{display:grid;
grid-template-columns:1.55fr 1fr;gap:70px;padding:60px 0 42px;align-items:end}
h1{font-family:Georgia,serif;font-weight:normal;font-size:clamp(46px,6.6vw,86px);
line-height:1.02;letter-spacing:-.055em;margin:19px 0 24px}
h1 em{color:var(--blue);font-weight:normal}.intro{font-size:15px;
line-height:1.7;max-width:460px;color:var(--muted)}.scope{border-top:1px solid;
padding-top:19px}.scope p{display:flex;justify-content:space-between;
border-bottom:1px solid var(--line);padding:13px 0;margin:0;font-size:13px}
.scope b{font-family:monospace;font-size:18px}.metrics{display:grid;
grid-template-columns:repeat(4,1fr);border-top:2px solid;
border-bottom:1px solid var(--ink);padding:27px 0}
.metric{padding:0 25px;border-right:1px solid var(--line)}
.metric:first-child{padding-left:0}.metric:last-child{border:0}
.metric strong{display:block;font-size:clamp(36px,4.6vw,60px);
font-weight:normal;letter-spacing:-.055em;font-variant-numeric:tabular-nums}
.metric span{font-size:12px;display:block;margin-top:8px;color:var(--muted)}
.metric.alert strong{color:var(--red)}.quality{padding:25px 0 10px}
.quality-track{display:flex;height:7px;background:#e6e8df}
.segment{min-width:0}.valid{background:var(--blue)}.invalid{background:var(--red)}
.blank{background:var(--gray)}.legend{display:flex;gap:23px;flex-wrap:wrap;
font-size:11px;color:var(--muted);margin:13px 0}.legend i{display:inline-block;
width:7px;height:7px;margin-right:7px}.chapter{padding-top:48px;scroll-margin:20px}
.chapter-title{display:flex;gap:20px;align-items:baseline;
border-bottom:1px solid var(--ink);padding-bottom:18px;margin-bottom:26px}
.index{color:var(--blue);font-size:12px}h2{font-size:25px;font-weight:normal;
letter-spacing:-.025em;margin:0}.chapter-title .note{margin-left:auto}
.note{font-size:11px;color:var(--muted);line-height:1.6}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:54px}
h3{font-size:13px;font-weight:bold;margin:0 0 24px}.bar{margin:18px 0}
.bar-label{display:flex;justify-content:space-between;gap:20px;
font-size:12px;overflow-wrap:anywhere}.bar-label b{font-family:monospace;
font-weight:normal}meter{display:block;width:100%;height:7px;margin-top:9px;
appearance:none;border:0;background:#e6e8df;border-radius:0}
meter::-webkit-meter-bar{background:#e6e8df;border:0;border-radius:0}
meter::-webkit-meter-optimum-value{background:var(--blue);border-radius:0}
meter::-moz-meter-bar{background:var(--blue)}
.danger meter{accent-color:var(--red)}
.danger meter::-webkit-meter-optimum-value{background:var(--red)}
.danger meter::-moz-meter-bar{background:var(--red)}
table{width:100%;border-collapse:collapse;font-size:13px;table-layout:fixed}
th{text-align:left;font-size:9px;letter-spacing:.1em;color:var(--muted);
font-weight:normal;padding:0 0 11px}td{padding:17px 0;
border-top:1px solid var(--line);overflow-wrap:anywhere}
th:first-child,td:first-child{width:40px;color:var(--muted)}
th:last-child,td:last-child{width:70px;text-align:right;font-family:monospace}
.alert-layout{display:grid;grid-template-columns:1fr 2fr;gap:54px}
.alert-list{list-style:none;padding:0;margin:0;counter-reset:alert}
.alert-list li{counter-increment:alert;padding:18px 0 18px 42px;
border-top:1px solid var(--line);position:relative;font-size:12px;
line-height:1.8;overflow-wrap:anywhere}
.alert-list li:before{content:counter(alert,decimal-leading-zero);
position:absolute;left:0;color:var(--red);font-family:monospace}
.tag{display:inline-block;color:var(--red);font-size:10px;
border:1px solid #d5afa1;padding:5px 8px;margin-bottom:17px}
.empty{color:var(--muted);font-size:13px;padding:18px 0}
details{border-top:1px solid var(--line);border-bottom:1px solid var(--line)}
summary{padding:19px 0;cursor:pointer;font-size:13px}
pre{background:#eaece4;padding:22px;margin:0 0 20px;font-size:11px;
line-height:1.9;white-space:pre-wrap;overflow-wrap:anywhere}
footer{border-top:2px solid var(--ink);margin-top:54px;padding:25px 0 35px;
display:flex;justify-content:space-between;gap:30px;font-size:12px}
footer p{margin:0 0 10px}.exports{display:flex;gap:22px;flex-wrap:wrap}
@media(max-width:700px){body{padding:0 20px}.masthead{align-items:flex-start;
flex-direction:column;gap:15px}nav{gap:20px}.hero{grid-template-columns:1fr;
gap:24px;padding-top:35px}.metrics{grid-template-columns:1fr 1fr;gap:25px 0}
.metric:nth-child(3){padding-left:0}.metric:nth-child(2){border:0}
.grid,.alert-layout{grid-template-columns:1fr;gap:30px}
.chapter-title{flex-wrap:wrap;gap:12px}.chapter-title .note{margin-left:0;
width:100%}footer{flex-direction:column}.scope p{font-size:12px}}
@media print{body{padding:0;max-width:none;background:white;font-size:11px}
nav{display:none}.hero{padding-top:20px}h1{font-size:48px}.chapter{padding-top:25px}
.grid,.alert-layout{gap:24px}section,table,.metrics{break-inside:avoid}
footer{margin-top:25px}a{text-decoration:none}}
"""


def text(value: object) -> str:
    """Affiche les valeurs issues des logs comme texte, jamais comme HTML."""
    return escape(safe_text(value, 300))


def ranking(title: str, counts: Mapping[str, int], top: int) -> str:
    rows = ''.join(
        f'<tr><td>{index:02d}</td><td>{text(name)}</td><td>{count}</td></tr>'
        for index, (name, count) in enumerate(top_counts(counts, top), 1)
    )
    body = ('<table><thead><tr><th>#</th><th>Identité</th><th>Logs</th>'
            f'</tr></thead><tbody>{rows}</tbody></table>')
    content = body if rows else '<p class="empty">Aucune donnée.</p>'
    return f'<section><h3>{title}</h3>{content}</section>'


def bars(title: str, counts: Mapping[str, int]) -> str:
    maximum = max(counts.values(), default=1) or 1
    rows = ''.join(
        '<div class="bar"><div class="bar-label">'
        f'<span>{text(LABELS.get(name, name))}</span><b>{count}</b></div>'
        f'<meter min="0" max="{maximum}" value="{count}" '
        f'aria-label="{text(name)} : {count}">{count}</meter></div>'
        for name, count in sorted(counts.items(), key=lambda x: (-x[1], x[0]))
    )
    return (f'<section><h3>{title}</h3>{rows or "Aucune donnée."}'
            '<p class="note">Longueurs relatives au maximum de cette série.'
            '</p></section>')


def chapter(number: str, title: str, note: str = '') -> str:
    return (f'<div class="chapter-title"><span class="index">{number}</span>'
            f'<h2>{title}</h2><span class="note">{note}</span></div>')


def render_html(
    result: Mapping[str, Any], *, top: int = 5,
    preview: Sequence[str] = (), alerts: Sequence[str] = (),
) -> str:
    """Présente les chiffres réels sans inventer de score de menace."""
    counts = result['ingestion']
    analysis = result['analysis']
    total = counts['lines']
    accepted = counts['valid_lines']
    rate = f'{100 * accepted / total:.1f} %' if total else '—'
    metrics = ''.join(
        f'<div class="metric {kind}"><strong>{value}</strong>'
        f'<span>{label}</span></div>'
        for label, value, kind in (
            ('Lignes parcourues', total, ''),
            ('Événements analysés', accepted, ''),
            ('Entrées invalides', counts['invalid_lines'], ''),
            ('Alertes émises', result['total_alerts'], 'alert'),
        )
    )
    quality = ''.join(
        f'<span class="segment {kind}" style="width:'
        f'{100 * counts[key] / total if total else 0:.3f}%"></span>'
        for key, kind in (('valid_lines', 'valid'),
                          ('invalid_lines', 'invalid'),
                          ('blank_lines', 'blank'))
    )
    legend = ''.join(
        f'<span><i class="{kind}"></i>{label} · {counts[key]}</span>'
        for key, kind, label in (
            ('valid_lines', 'valid', 'Valides'),
            ('invalid_lines', 'invalid', 'Invalides'),
            ('blank_lines', 'blank', 'Vides'),
        )
    )
    charts = bars('Gravité des événements', analysis['counts_by_level'])
    charts += bars('Nature des événements', analysis['counts_by_category'])
    ranks = ranking('Utilisateurs les plus actifs',
                    analysis['counts_by_user'], top)
    ranks += ranking('Adresses IP les plus actives',
                     analysis['counts_by_ip'], top)
    examples = ''.join(f'<li>{text(alert)}</li>' for alert in alerts)
    missing = result['total_alerts'] - len(alerts)
    alert_note = (f'{missing} alerte(s) supplémentaire(s) dans l’export.'
                  if missing else 'Toutes les alertes sont affichées.')
    sample = ('<div class="chapter">' + chapter('04', 'Traces de lecture')
              + '<details><summary>Déplier les premiers événements normalisés'
              + f' · {len(preview)} aperçu(s)</summary><pre>'
              + escape('\n'.join(preview)) + '</pre></details></div>'
              if preview else '')
    return (
        '<!doctype html><html lang="fr"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>Lecture du flux — rapport d’analyse</title><style>{STYLE}'
        '</style></head><body><div class="masthead">'
        '<a class="brand" href="#">ING3 / OBSERVATOIRE DES LOGS</a>'
        '<nav aria-label="Sections du rapport"><a href="#composition">Flux'
        '</a><a href="#identities">Identités</a><a href="#alerts">Alertes</a>'
        '<a href="#exports">Exports ↗</a></nav></div><main>'
        '<header class="hero"><div><div class="eyebrow">Rapport d’exécution'
        '</div><h1>Lecture<br><em>du flux.</em></h1>'
        '<p class="intro">Du journal brut aux signaux de sécurité : '
        'une lecture des événements, des identités et des alertes observées.'
        '</p></div><aside class="scope"><div class="eyebrow">Périmètre observé'
        f'</div><p>Adresses IP actives<b>{len(analysis["active_ips"])}</b></p>'
        '<p>Utilisateurs distincts'
        f'<b>{len(analysis["counts_by_user"])}</b></p>'
        f'<p>Part des lignes acceptées<b>{rate}</b></p>'
        '</aside></header>'
        f'<div class="metrics">{metrics}</div><div class="quality">'
        f'<div class="quality-track" aria-hidden="true">{quality}</div>'
        f'<div class="legend">{legend}</div></div>'
        '<div class="chapter" id="composition">'
        + chapter('01', 'Composition du flux', 'Événements valides uniquement')
        + f'<div class="grid">{charts}</div></div>'
        '<div class="chapter" id="identities">'
        + chapter('02', 'Identités observées',
                  f'Les {top} premières par volume')
        + f'<div class="grid">{ranks}</div></div>'
        '<div class="chapter" id="alerts">'
        + chapter('03', 'Signaux de sécurité', 'Une alerte ne prouve pas une '
                  'compromission')
        + '<div class="alert-layout"><div class="danger">'
        + bars('Répartition des alertes', result['alerts_by_type'])
        + '</div><section><span class="tag">PREMIÈRES OCCURRENCES</span>'
        + (f'<ol class="alert-list">{examples}</ol>' if alerts
           else '<p class="empty">Aucune alerte.</p>')
        + f'<p class="note">Ordre du flux. {alert_note}</p></section></div>'
        f'</div>{sample}</main><footer id="exports"><div>'
        '<p class="eyebrow">Données de cette analyse</p><div class="exports">'
        '<a href="summary.json">Statistiques ↗</a>'
        '<a href="alerts.jsonl">Toutes les alertes ↗</a>'
        '<a href="audit.json">Audit ↗</a></div></div>'
        '<div class="note">Consultable hors ligne · Aucun service externe<br>'
        'Extraits limités par --top et --preview ; exports complets conservés.'
        '</div></footer></body></html>'
    )
