import json
import time

import falcon
from falcon import testing
import fiki
import pytest

from heti_wallet.app import create_app, MAX_BODY

PORT = 7433
BASE = '/v1/holder'
CODE = 'pair-secret'


class Holder:
    async def identity(self): return {'aid': 'public'}
    async def registries(self, count): return [str(i) for i in range(count)]
    async def copies(self, count): return [{'aid': str(i)} for i in range(count)]
    def inbox(self): return []
    def receive(self, grant): return {'id': 'inbox'}
    async def decide(self, id, decision): return {'decision': decision}
    def credentials(self): return []
    def detail(self, said): return {'said': said}
    async def recheck(self, said): return {'said': said, 'valid': True}
    def preview(self, said, level, recipient): return {'token': 'preview', 'grant': 'YWJj'}
    def present(self, token): return {'token': token, 'grant': 'YWJj'}
    async def take_request(self, payload): return {'token': 'request', 'payload': payload}
    def request_preview(self, token, said): return {'token': 'preview', 'request': token, 'said': said}
    async def answer(self, token, preview): return {'request': token, 'preview': preview}


@pytest.fixture
def client():
    holder = Holder()
    client = testing.TestClient(create_app(holder, port=PORT, pairing_code=CODE))
    client.holder = holder
    return client


def request(client, path, method='GET', body=None, key=None, headers=None, **sign):
    raw = body if isinstance(body, bytes) else (json.dumps(body).encode() if body is not None else b'')
    hdr = {'Host': f'127.0.0.1:{PORT}'}
    if body is not None: hdr['Content-Type'] = 'application/json'
    if key:
        hdr.update(fiki.sign_request(key=key, method=method, url=f'http://127.0.0.1:{PORT}{path}', body=raw or None, **sign))
    hdr.update(headers or {})
    return client.simulate_request(path=path,method=method,body=raw,headers=hdr,host=hdr.pop('Host'),port=None)


def pair(client):
    key = fiki.Key.generate()
    r = request(client,BASE+'/pair','POST',{'code':CODE,'aid':key.aid})
    assert r.status_code == 200, r.text
    return key


def test_pair_once_and_signed_routes(client):
    key = pair(client)
    assert request(client,BASE+'/pair','POST',{'code':CODE,'aid':key.aid}).status_code == 409
    paths = [(BASE+'/identity','POST',{}),(BASE+'/registries','POST',{'count':2}),
             (BASE+'/copies','POST',{'count':2}),
             (BASE+'/inbox','GET',None),(BASE+'/inbox','POST',b'grant'),
             (BASE+'/inbox/id','POST',{'decision':'admit'}),
             (BASE+'/credentials','GET',None),(BASE+'/credentials/said','GET',None),
             (BASE+'/credentials/said/recheck','POST',{}),
             (BASE+'/credentials/said/preview','POST',{'level':'compact','recipient':'aid'}),
             (BASE+'/present','POST',{'token':'preview'}),
             (BASE+'/requests','POST',{'payload':'{}'}),
             (BASE+'/requests/t/preview','POST',{'said':'E'}),
             (BASE+'/requests/t/answer','POST',{'preview':'p'})]
    for path,method,body in paths:
        assert request(client,path,method,body).status_code==401
        r=request(client,path,method,body,key)
        assert r.status_code==200, r.text
        assert 'access-control-allow-origin' not in r.headers


@pytest.mark.parametrize('headers,status', [({'Host':'evil.example'},403),({'Host':'localhost:9999'},403),({'Origin':'https://evil.example'},403)])
def test_pair_boundary(client,headers,status):
    assert request(client,BASE+'/pair','POST',{'code':CODE,'aid':fiki.Key.generate().aid},headers=headers).status_code==status


@pytest.mark.parametrize('body', [b'no json',[],{}, {'code':'wrong','aid':'bad'}, {'code':CODE,'aid':'bad'}, {'code':4,'aid':'bad'}, {'code':CODE,'aid':[]}, {'code':CODE,'aid':'B'*100}, {'code':CODE,'aid':'B'*44,'extra':1}])
def test_bad_pair(client,body):
    assert request(client,BASE+'/pair','POST',body).status_code in (400,401)
    pair(client)


def test_pair_type_size_and_allowed_origin(client):
    assert request(client,BASE+'/pair','POST',b'{}',headers={'Content-Type':'text/plain'}).status_code==415
    assert request(client,BASE+'/pair','POST',b'x'*(MAX_BODY+1)).status_code==413
    k=fiki.Key.generate()
    assert request(client,BASE+'/pair','POST',{'code':CODE,'aid':k.aid},headers={'Origin':f'http://127.0.0.1:{PORT}'}).status_code==200


def test_a_request_may_be_dated_one_second_ahead_and_no_more(client):
    """fiki 0.8.0 refuses a zero skew; the smallest window it allows is one second (@2j2nu8sd)."""
    k=pair(client)
    path=BASE+'/credentials'
    assert request(client,path,key=k,created=int(time.time())+1).status_code==200
    r=request(client,path,key=k,created=int(time.time())+3)
    assert r.status_code==401
    assert r.json['code']=='e.id.expired.signature.f'


def test_auth_refusals(client):
    k=pair(client)
    path=BASE+'/credentials'
    for delta in [-120, 120]:
        r=request(client,path,key=k,created=int(time.time())+delta)
        assert r.status_code==401
        assert r.json['code']=='e.id.expired.signature.f'
    assert request(client,path,key=fiki.Key.generate()).status_code==401
    assert request(client,path,key=k,covered=['@method','@authority','@path']).status_code==400
    assert request(client,path,key=k,headers={'Signature':'bad'}).status_code==401
    r=request(client,BASE+'/identity','POST',{},k,headers={'Content-Digest':'sha-256=:AAAA:'})
    assert r.status_code in (400,401)
    signed=fiki.sign_request(key=k,method='POST',url=f'http://127.0.0.1:{PORT}'+BASE+'/identity',body=b'{}')
    assert request(client,BASE+'/identity','POST',b'{ }',headers=signed).json['code']=='e.proof.body.digest.f'
    signed=fiki.sign_request(key=k,method='POST',url=f'http://127.0.0.1:{PORT}'+BASE+'/identity')
    assert request(client,BASE+'/identity','POST',b'{}',headers=signed).status_code==400


@pytest.mark.parametrize('path,body', [('/identity',{'x':1}),('/registries',{'count':True}),('/registries',{'count':0}),('/registries',{'count':33}),('/registries',{'count':'1'}),('/copies',{'count':0}),('/copies',{'count':17}),('/inbox/id',{'decision':'x'}),('/present',{'token':[]}),('/present',{'token':''}),('/present',{'token':'x'*257}),('/credentials/s/preview',{'level':'x','recipient':'a'}),('/credentials/s/preview',{'level':'compact'}),('/identity',[]),('/identity',b'no'),('/requests',{'payload':''}),('/requests',{'payload':'x'*4097}),('/requests',{'payload':7}),('/requests/t/preview',{'said':''}),('/requests/t/answer',{})])
def test_bad_inputs(client,path,body):
    k=pair(client)
    assert request(client,BASE+path,'POST',body,k).status_code==400


def test_unknown_and_method_named_errors(client):
    k=pair(client)
    assert request(client,'/missing',key=k).json['code']=='e.state.missing.route.f'
    r=request(client,BASE+'/credentials','DELETE',key=k)
    assert r.status_code==405
    assert 'allow' in r.headers
    assert r.json['code']=='e.feature.unsupported.method.f'
    class Door:
        async def on_get(self,req,resp): resp.media={'protected':True}
    client.app.add_route('/new-door',Door())
    assert request(client,'/new-door').status_code==401
    assert request(client,'/new-door',key=k).status_code==200


def test_error_does_not_leak(client,caplog):
    from heti_wallet.errors import WalletError
    async def broken(): raise RuntimeError('PRIVATE_KEY_MATERIAL')
    client.holder.identity=broken
    k=pair(client)
    r=request(client,BASE+'/identity','POST',{},k)
    assert r.status_code==500
    assert 'PRIVATE_KEY_MATERIAL' not in r.text+caplog.text
    async def known(): raise WalletError('e.state.missing.credential.f','The credential is absent.',404)
    client.holder.identity=known
    assert request(client,BASE+'/identity','POST',{},k).status_code==404


def test_branding(client):
    r=request(client,'/branding.json')
    assert r.status_code==200
    assert r.json['name']
    from heti_wallet.app import validate_branding
    assert validate_branding({'name':'Demo','logo':'/static/logo.svg','colors':{'accent':'#112233'}})['name']=='Demo'
    for invalid in [[],{'extra':1},{'name':''},{'name':5},{'name':'x'*81},{'logo':'https://evil.test/x'},{'logo':'//evil.test/x'},{'colors':[]},{'colors':{'x':'red'}},{'colors':{'accent':'url(x)'}}]:
        with pytest.raises(Exception): validate_branding(invalid)


def test_all_read_routes_refuse_post(client):
    k=pair(client)
    for path in ('/credentials','/credentials/said'):
        assert request(client,BASE+path,'POST',{},k).status_code==405


def test_bounds_and_pair_secret(client):
    key=fiki.Key.generate()
    for aid,code in [('Z'*44,CODE),(key.aid,'wrong')]:
        assert request(client,BASE+'/pair','POST',{'aid':aid,'code':code}).status_code==401
    for path,headers in [('/'+'x'*2049,{}),('/',{'X-Large':'x'*16400})]:
        assert request(client,path,headers=headers).status_code==413


@pytest.mark.parametrize('retryable',[False,True])
def test_upstream_error_is_safe(client,retryable):
    from bakobo.errors import ErrorCode
    error=ErrorCode('e.env.test.r' if retryable else 'e.proof.test.f','Private detail {secret}.',args=('secret',))
    async def fail(): raise error(secret='PRIVATE')
    client.holder.identity=fail
    key=pair(client)
    response=request(client,BASE+'/identity','POST',{},key)
    assert response.status_code==(503 if retryable else 400)
    assert response.json['code']==error.code
    assert 'PRIVATE' not in response.text


def test_static_get_only_and_security_headers(client):
    response=request(client,'/')
    assert response.status_code==200
    assert response.headers['cache-control']=='no-store'
    assert response.headers['x-content-type-options']=='nosniff'
    assert "frame-ancestors 'none'" in response.headers['content-security-policy']
    assert request(client,'/static/wallet.js','POST',{}).status_code==401
    assert request(client,'/static/../app.py').status_code==401


def test_signed_query_and_raw_path_are_bound(client):
    from urllib.parse import urlsplit
    key=pair(client)
    for signed_target,arrived_target in [(BASE+'/credentials?limit=1',BASE+'/credentials?limit=2'),
                                          (BASE+'/credentials',BASE+'/cre%64entials')]:
        headers=fiki.sign_request(key=key,method='GET',url=f'http://127.0.0.1:{PORT}'+signed_target)
        target=urlsplit(arrived_target)
        result=client.simulate_get(path=target.path,query_string=target.query,headers=headers,host='127.0.0.1',port=PORT)
        assert result.status_code==401
    target=BASE+'/credentials?limit=1'
    headers=fiki.sign_request(key=key,method='GET',url=f'http://127.0.0.1:{PORT}'+target)
    assert client.simulate_get(path=BASE+'/credentials',query_string='limit=1',headers=headers,host='127.0.0.1',port=PORT).status_code==200


def test_body_is_bounded_before_signature_parsing(client):
    key=pair(client)
    result=client.simulate_post(path=BASE+'/identity',body=b'x'*(MAX_BODY+1),headers={'Signature':'unparsed'},host='127.0.0.1',port=PORT)
    assert result.status_code==413


def test_deeply_nested_json_is_a_named_input_refusal(client):
    key=pair(client)
    nested=b'['*20000+b'0'+b']'*20000
    response=request(client,BASE+'/identity','POST',nested,key)
    assert response.status_code==400
    assert response.json['code']=='e.input.format.request.fields.f'


def test_request_routes_pass_their_fields_through(client):
    k = pair(client)
    assert request(client, BASE+'/requests', 'POST', {'payload': 'qr text'}, k).json == {
        'token': 'request', 'payload': 'qr text'}
    assert request(client, BASE+'/requests/abc/preview', 'POST', {'said': 'Esaid'}, k).json == {
        'token': 'preview', 'request': 'abc', 'said': 'Esaid'}
    assert request(client, BASE+'/requests/abc/answer', 'POST', {'preview': 'p1'}, k).json == {
        'request': 'abc', 'preview': 'p1'}
    preview = request(client, BASE+'/credentials/s/preview', 'POST',
                      {'level': 'voter-roll', 'recipient': 'aid'}, k)
    assert preview.status_code == 200
