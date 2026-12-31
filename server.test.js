import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { pbkdf2Sync, randomBytes } from 'node:crypto'

test('client state, read-only access, machine editing and heartbeat', async t => {
  const password = randomBytes(12).toString('hex')
  const admin = '9000000010'
  const secret = randomBytes(32).toString('hex')
  const child = spawn(process.execPath, ['server.js'], { cwd: new URL('.', import.meta.url),
    env: { ...process.env, PORT: '0', AMRUT_DB: ':memory:', ADMIN_MOBILE: admin, ADMIN_PASSWORD: password,
      AMRUT_HEARTBEAT_KEYS: JSON.stringify({ 'STH-0001': secret }) } })
  t.after(() => child.kill())
  const port = String((await once(child.stdout, 'data'))[0]).trim().split(' ').pop()
  let cookie = ''
  async function request(path, body, status = 200, headers = {}) {
    const response = await fetch('http://127.0.0.1:' + port + '/api/' + path, {
      method: body ? 'POST' : 'GET', headers: { Cookie: cookie, 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body),
    })
    const payload = await response.json()
    assert.equal(response.status, status, payload.error)
    if (response.headers.has('set-cookie')) cookie = response.headers.get('set-cookie').split(';')[0]
    return payload
  }
  await request('auth/login', { mobile: admin, password })
  const { data } = await request('state')
  const project = data.projects[0]
  const id = 'client-' + project.id
  const salt = randomBytes(16)
  const client = { name: project.client, phone: '9000000011', email: 'user@example.test',
    address: 'Office', state: 'Maharashtra', district: 'Nashik', city: 'Nashik', type: 'Private', logo: 'test' }
  const passwordCredential = { algorithm: 'PBKDF2-SHA-256', iterations: 210000, salt: salt.toString('hex'),
    hash: pbkdf2Sync(password, salt, 210000, 32, 'sha256').toString('hex') }
  const saved = await request('clients/save', [{ ...client, passwordCredential }, id])
  assert.ok(!JSON.stringify(saved).includes(passwordCredential.hash))
  await request('clients/save', [{ ...client, name: 'Other', email: '' }], 400)
  await request('clients/save', [{ ...client, name: 'Other', phone: '9000000012', email: 'USER@example.test' }], 400)
  const cleared = await request('clients/save', [{ ...client, contactEmail: '' }, id])
  assert.equal(cleared.data.clients.find(row => row.id === id).email, '')
  const device = data.devices[0]
  const edit = { deviceId: device.deviceId, clientId: id, projectId: project.id, amount: 20, duration: 50,
    status: 'Active', city: 'Nashik', paymentModes: ['Coin Acceptor'] }
  const updated = await request('devices/register', [edit, device.id])
  assert.equal(updated.result.amount, 20)
  assert.equal(updated.result.qr.token, device.qr.token)
  assert.equal(updated.result.serial, device.serial)
  await request('heartbeat/' + device.id, {}, 401)
  await request('heartbeat/' + device.id, {}, 200, { Authorization: 'Bearer ' + secret })
  await request('auth/login', { mobile: client.phone, password })
  await request('state', undefined, 401, { 'X-Workspace-Account': 'Super Admin' })
  assert.equal((await request('auth/session')).clientId, id)
  const scoped = (await request('state')).data
  assert.deepEqual(scoped.projects.map(row => row.id), [project.id])
  assert.equal(scoped.clients.length, 1)
  assert.equal(scoped.users.length, 0)
  assert.ok(scoped.transactions.length > 0)
  for (const key of ['devices', 'transactions', 'sessions', 'alerts', 'scans']) {
    assert.ok(scoped[key].every(row => row.projectId === project.id))
  }
  await request('devices/register', [edit, device.id], 403)
})
