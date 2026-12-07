"""MRTT 1.3 under the panel: server binding of VK/MAX accounts from the account lab, MDTT and config links."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import subprocess
import time

# The app reaches the TURN issuer on this TCP port of the config's host (MRTT BINDING_PORT).
BINDING_PORT = 56002
# MDTT answers behind the shared DNS router on loopback; the router forwards the MDTT zone here.
MDTT_PORT = 5375
ACCOUNT_ID = re.compile(r'[A-Za-z0-9_-]{1,64}')
DOMAIN = re.compile(r'([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')
# Grants last up to a year in MRTT; they are reissued well before that.
GRANT_DAYS = 365
GRANT_REFRESH = 30*86400
R = None


def configure(runtime):
    global R
    R = runtime


def folder():
    return R['ROOT']/'mrtt'


def lab():
    path = folder()/'lab.json'
    return json.loads(path.read_text()) if path.exists() else {'accounts': {}, 'users': {}, 'provider': ''}


def server_args():
    d = folder()
    return ['--provider-accounts-dir', d/'accounts', '--provider-key-file', d/'accounts.key', '--turn-bindings', d/'turn-bindings.json']


def prepare():
    """Private files the server needs at start; a MRTT 1.0 database is kept aside, its users are recreated."""
    d = folder()
    legacy = d/'mrtt.db'
    if legacy.exists():
        backup = d/('mrtt-1.0-backup-'+str(int(time.time())))
        backup.mkdir(mode=0o700)
        for name in ('mrtt.db', 'mrtt.db-wal', 'mrtt.db-shm', 'deploy-overrides.json', 'passwords.json.imported'):
            if (d/name).exists():
                shutil.move(str(d/name), str(backup/name))
    (d/'accounts').mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(d/'accounts', 0o700)
    if not (d/'accounts.key').exists():
        R['atomic'](d/'accounts.key', base64.b64encode(secrets.token_bytes(32)).decode()+'\n')
    if not (d/'turn-bindings.json').exists():
        R['atomic'](d/'turn-bindings.json', {'grants': {}})
    mdtt = d/'mdtt'
    mdtt.mkdir(mode=0o700, exist_ok=True)
    if not re.fullmatch(r'[0-9a-f]{32}', (mdtt/'encrypt_key.txt').read_text().strip() if (mdtt/'encrypt_key.txt').exists() else ''):
        R['atomic'](mdtt/'encrypt_key.txt', secrets.token_hex(16))


def mdtt_domain(cfg):
    domain = str(cfg.get('mdtt_domain', '')).strip().lower().rstrip('.')
    return domain if domain and len(domain) <= 120 and DOMAIN.fullmatch(domain) else ''


def mdtt_ns(cfg):
    """The router answers NS for the MDTT zone with this name; the installation's DNS NS by default."""
    ns = str(cfg.get('mdtt_ns', '')).strip().lower().rstrip('.')
    if not ns:
        install = R['ROOT'].parent/'installation.json'
        ns = json.loads(install.read_text()).get('dns_ns', '') if install.exists() else ''
    return ns if ns and DOMAIN.fullmatch(ns) else ''


def validate_settings(cfg):
    raw = str(cfg.get('mdtt_domain', '')).strip().lower().rstrip('.')
    if raw and not mdtt_domain(cfg):
        raise ValueError('Домен MDTT: укажите домен без порта и пути, до 120 символов')
    ns = str(cfg.get('mdtt_ns', '')).strip().lower().rstrip('.')
    if ns and not DOMAIN.fullmatch(ns):
        raise ValueError('NS-имя MDTT: укажите домен с A-записью на эту VPS')
    if raw and not mdtt_ns(cfg):
        raise ValueError('Для MDTT укажите NS-имя, A-запись которого указывает на эту VPS')
    if raw and mdtt_ns(cfg) == raw:
        raise ValueError('NS-имя MDTT должно отличаться от домена MDTT')
    cfg['mdtt_domain'] = raw
    cfg['mdtt_ns'] = ns


def mdtt_active():
    """(domain, ns) when the MRTT inbound runs with MDTT here."""
    s = R['state']()
    if not s['profiles'].get('mrtt') or s.get('disabled', {}).get('mrtt') or not (folder()/'settings.json').exists():
        return '', ''
    cfg = R['settings']('mrtt')
    domain = mdtt_domain(cfg)
    return (domain, mdtt_ns(cfg)) if domain else ('', '')


def dns_entries():
    """Zone and route of MDTT for the shared DNS router (wdtt-dns)."""
    domain, ns = mdtt_active()
    if not domain or not ns:
        return {}, []
    domains = [domain]+[value for value in [previous_domain()] if value and value != domain]
    return {name: ns for name in domains}, [dict(domain=name, target='127.0.0.1:'+str(MDTT_PORT)) for name in domains]


def previous_domain():
    path = folder()/'mdtt'/'previous'
    value = path.read_text().strip() if path.exists() else ''
    return value if DOMAIN.fullmatch(value or '-') else ''


def mdtt_process(cfg, ns_ip):
    """Starts MDTT for the configured domain; a changed domain keeps answering on the previous one."""
    domain = mdtt_domain(cfg)
    d = folder()/'mdtt'
    current = (d/'current').read_text().strip() if (d/'current').exists() else ''
    if not domain:
        (d/'current').unlink(missing_ok=True)
        return None
    if current and current != domain:
        R['atomic'](d/'previous', current)
    R['atomic'](d/'current', domain)
    domains = [domain]+[value for value in [previous_domain()] if value and value != domain]
    config = '\n'.join([
        'DOMAIN = ['+', '.join(json.dumps(value) for value in domains)+']',
        'PROTOCOL_TYPE = "TCP"',
        'FORWARD_IP = '+json.dumps(ns_ip),
        'FORWARD_PORT = '+str(BINDING_PORT),
        'UDP_HOST = "127.0.0.1"',
        'UDP_PORT = '+str(MDTT_PORT),
        'DATA_ENCRYPTION_METHOD = 5',
        'ENCRYPTION_KEY_FILE = '+json.dumps(str(d/'encrypt_key.txt')),
        'LOG_LEVEL = "WARN"', ''])
    R['atomic'](d/'server_config.toml', config)
    binary = R['BIN']/'mdtt'
    if not binary.exists():
        print('MDTT: ядро не установлено', flush=True)
        return None
    return subprocess.Popen([str(binary), '-config', str(d/'server_config.toml'), '-nowait'], cwd=d)


def certificate_pin():
    pem = (folder()/'web_cert.pem').read_text()
    return 'sha256/'+base64.b64encode(hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).digest()).decode()


def server_access(provider):
    """What the config link carries for server binding: the API pin, the default service and MDTT."""
    cfg = R['settings']('mrtt')
    access = {'pin': certificate_pin()}
    if provider in ('vk', 'max'):
        access['prov'] = provider
    domain = mdtt_domain(cfg)
    if domain:
        access['dns'] = domain
        access['dk'] = (folder()/'mdtt'/'encrypt_key.txt').read_text().strip()
    return json.dumps(access, separators=(',', ':'))


def user_accounts(sub_id, settings):
    """Accounts the panel assigned to this subscription: provider -> lab ID."""
    entry = settings.get('users', {}).get(sub_id, {})
    return {provider: entry[provider] for provider in ('vk', 'max') if ACCOUNT_ID.fullmatch(str(entry.get(provider, '')))}


def link_provider(accounts, preferred):
    if preferred in accounts:
        return preferred
    return next((provider for provider in ('vk', 'max') if provider in accounts), '')


def links(rows, owners):
    """mrtt:// links of the users; built once per content and cached (the format encrypts with a random nonce)."""
    cfg = R['protocol_config']('mrtt')
    port = R['spec']('mrtt')['port']
    cache_path = folder()/'links.json'
    cache = json.loads(cache_path.read_text()) if cache_path.exists() else {}
    settings = lab()
    access = {}
    wanted = {}
    for row in rows:
        accounts = user_accounts(owners.get(row['password'], ''), settings)
        fields = {'v': '2', 'name': row['name'][:100], 'host': cfg['host'], 'peer': str(port), 'password': row['password'],
                  'client': str(cfg['client_port']), 'workers': '9'}
        if row.get('diag_key'):
            fields['dk'] = row['diag_key']
        provider = link_provider(accounts, settings.get('provider', ''))
        if provider not in access:
            access[provider] = server_access(provider)
        fields['sa'] = access[provider]
        key = hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()
        row['_link_key'] = key
        if key not in cache:
            wanted[key] = fields
    if wanted:
        output = R['run']('/usr/local/bin/wdtt-app', 'mrtt-link', input=json.dumps(wanted))
        cache.update(json.loads(output))
    live = {row['_link_key'] for row in rows}
    if wanted or cache.keys() != live:
        cache = {key: value for key, value in cache.items() if key in live}
        R['atomic'](cache_path, cache)
    for row in rows:
        row['link'] = cache[row.pop('_link_key')]


def store(*args, input=None):
    return R['run'](R['BIN']/'mrtt', *server_args(), *args, input=input)


def apply_lab(data):
    """The panel's accounts for this VPS and the accounts of each subscription; called by the panel."""
    accounts = data.get('accounts', {})
    users = data.get('users', {})
    provider = data.get('provider', '')
    if not isinstance(accounts, dict) or not isinstance(users, dict) or provider not in ('', 'vk', 'max'):
        raise ValueError('Некорректные аккаунты MRTT')
    for account_id, account in accounts.items():
        if not ACCOUNT_ID.fullmatch(account_id) or not isinstance(account, dict) or account.get('provider') not in ('vk', 'max'):
            raise ValueError('Некорректный аккаунт '+str(account_id)[:64])
        record = account.get('record')
        if not isinstance(record, dict) or (record.get('transport') == 'vk') != (account['provider'] == 'vk'):
            raise ValueError('Некорректная запись аккаунта '+account_id)
    for sub_id, entry in users.items():
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', sub_id) or not isinstance(entry, dict):
            raise ValueError('Некорректная подписка')
        for key, value in entry.items():
            if key not in ('vk', 'max') or value not in accounts or accounts[value]['provider'] != key:
                raise ValueError('Подписке назначен неизвестный аккаунт')
    with R['locked']():
        prepare()
        present = json.loads(store('--provider-list') or '{}') if (R['BIN']/'mrtt').exists() else {}
        digests_path = folder()/'account-digests.json'
        digests = json.loads(digests_path.read_text()) if digests_path.exists() else {}
        for account_id, account in accounts.items():
            body = json.dumps(account['record'], sort_keys=True, separators=(',', ':'))
            digest = hashlib.sha256(body.encode()).hexdigest()
            if present.get(account_id) and present[account_id] != account['provider']:
                store('--provider-remove', account_id)
                present.pop(account_id)
            if account_id not in present or digests.get(account_id) != digest:
                store('--provider-import', account_id, input=body)
                digests[account_id] = digest
        for account_id in present:
            if account_id not in accounts:
                store('--provider-remove', account_id)
                digests.pop(account_id, None)
        R['atomic'](digests_path, digests)
        R['atomic'](folder()/'lab.json', {'accounts': {key: value['provider'] for key, value in accounts.items()},
                                         'users': users, 'provider': provider, 'updated_at': int(time.time())})
    return {}


def sync_grants(bundles, rows):
    """Issues each config the TURN grants of its subscription's accounts; an empty set unbinds it."""
    if not (R['BIN']/'mrtt').exists() or not (folder()/'lab.json').exists():
        return
    cfg = R['protocol_config']('mrtt')
    peer = cfg['host']+':'+str(R['spec']('mrtt')['port'])
    settings = lab()
    known = settings.get('accounts', {})
    issued_path = folder()/'grants.json'
    issued = json.loads(issued_path.read_text()) if issued_path.exists() else {}
    live = {row['password'] for row in rows}
    now = int(time.time())
    for sub_id, bundle in bundles.items():
        password = bundle.get('members', {}).get('mrtt')
        if not password or password not in live:
            continue
        accounts = sorted(value for value in user_accounts(sub_id, settings).values() if value in known)
        signature = hashlib.sha256(json.dumps([accounts, peer]).encode()).hexdigest()
        previous = issued.get(password, {})
        if previous.get('signature') == signature and (not accounts or now-previous.get('at', 0) < GRANT_REFRESH):
            continue
        store('--issue-turn-binding', input=json.dumps({'accounts': accounts, 'peer': peer, 'days': GRANT_DAYS, 'password': password}))
        issued[password] = {'signature': signature, 'at': now}
    issued = {key: value for key, value in issued.items() if key in live}
    R['atomic'](issued_path, issued)
