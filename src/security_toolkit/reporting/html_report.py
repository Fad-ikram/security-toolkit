"""HTML output, for people."""

from jinja2 import Environment

from security_toolkit.reporting.report import Report

TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Security report: {{ report.module }}</title>
<style>
  body { font: 16px/1.55 system-ui, sans-serif; max-width: 46rem; margin: 2rem auto;
         padding: 0 1rem; color: #17212b; background: #fff; }
  h1 { font-size: 1.6rem; margin-bottom: .25rem; }
  h2 { font-size: 1.15rem; margin-top: 2rem; }
  h3 { font-size: 1rem; margin: 0 0 .4rem; }
  .meta { color: #52606d; overflow-wrap: anywhere; }
  table { border-collapse: collapse; }
  th, td { text-align: left; padding: .25rem 1.5rem .25rem 0; border-bottom: 1px solid #dde3ea; }
  article { border-left: 6px solid; padding: .25rem 0 .25rem 1rem; margin: 1.25rem 0; }
  article p { margin: .3rem 0; }
  code { overflow-wrap: anywhere; }
  .high { border-color: #b42318; } .medium { border-color: #c4610a; }
  .low { border-color: #a68a00; } .info { border-color: #2f6fab; }
</style>
</head>
<body>
<h1>Security report: {{ report.module }}</h1>
<p class="meta">{{ report.target }}<br>{{ report.created }}<br>{{ report.details }}</p>
<h2>Summary</h2>
<table>
{% for severity, count in report.summary().items() %}
  <tr><th>{{ severity | capitalize }}</th><td>{{ count }}</td></tr>
{% endfor %}
</table>
<h2>Findings</h2>
{% for finding in report.sorted_findings() %}
<article class="{{ finding.severity }}">
  <h3>{{ finding.severity | capitalize }}: {{ finding.title }}</h3>
  <p>{{ finding.description }}</p>
  <p>Evidence: <code>{{ finding.evidence }}</code></p>
  <p>What to do: {{ finding.recommendation }}</p>
</article>
{% else %}
<p>No findings. This does not prove that there is no problem.</p>
{% endfor %}
<h2>Limitations</h2>
<ul>
{% for limit in report.limitations %}
  <li>{{ limit }}</li>
{% endfor %}
</ul>
</body>
</html>
"""


def render_html(report: Report) -> str:
    # Autoescaping is off by default in Jinja2; findings contain text from outside.
    environment = Environment(autoescape=True, trim_blocks=True)
    return environment.from_string(TEMPLATE).render(report=report)
