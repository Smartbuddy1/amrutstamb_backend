import { createServer } from 'node:http'
import { mkdirSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import { createHash, pbkdf2Sync, randomBytes, timingSafeEqual } from 'node:crypto'
import * as domain from './services/domain.js'
import { seed } from './mock/seed.js'

try {
  const env = await import('node:fs/promises')
  const text = await env.readFile(new URL('./.env', import.meta.url), 'utf8')
  for (const line of text.split(/\r?\n/)) {
    const match = line.match(/^([A-Z0-9_]+)=(.*)$/)
    if (match && process.env[match[1]] === undefined) process.env[match[1]] = match[2]
  }
} catch {}

const adminMobile = process.env.ADMIN_MOBILE
const adminPasswordHash = createHash('sha256').update(process.env.ADMIN_PASSWORD || '').digest()
const sessions = new Map()
const cookieName = 'amrut_session'
function sessionFor(req) {
  const token = (req.headers.cookie || '').split(';').map(value => value.trim())
    .find(value => value.startsWith(cookieName + '='))?.slice(cookieName.length + 1)
  const session = sessions.get(token)
  if (!session || session.expires < Date.now()) { sessions.delete(token); return false }
  return { authenticated: true, ...session }
}

mkdirSync(new URL('./data/', import.meta.url), { recursive: true })
const db = new DatabaseSync(process.env.AMRUT_DB || fileURLToPath(new URL('./data/amrut.sqlite', import.meta.url)))
db.exec('CREATE TABLE IF NOT EXISTS workspace (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, data TEXT NOT NULL)')
const select = db.prepare('SELECT revision, data FROM workspace WHERE id=1')
if (!select.get()) db.prepare('INSERT INTO workspace VALUES (1, 0, ?)').run(JSON.stringify(seed()))
const update = db.prepare('UPDATE workspace SET data=?, revision=revision+1 WHERE id=1')
domain.useDatabase({
  read: () => domain.normalizeMachineState(JSON.parse(select.get().data)),
  write: data => update.run(JSON.stringify(data)),
})
const methods = {
  clients: ['save', 'archive'], projects: ['save', 'update'],
  devices: ['save', 'register', 'update', 'changePcb', 'assign', 'simulate'],
  configuration: ['save'], qr: ['update', 'scan'], payments: ['begin', 'reconcile'],
  notifications: ['mark'], users: ['save'], settings: ['save', 'reset'],
}
const routes = new Map(Object.entries(methods).flatMap(([name, actions]) =>
  actions.map(action => ['/api/' + name + '/' + action, domain[name][action]])))

const server = createServer(async (req, res) => {
  function send(status, body) {
    res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' })
    res.end(JSON.stringify(body))
  }
  if (!['localhost', '127.0.0.1'].includes((req.headers.host || '').split(':')[0])) return send(403, { error: 'Local access only.' })
  try {
    if (req.method === 'POST' && req.url === '/api/auth/login') {
      const chunks = []
      for await (const chunk of req) chunks.push(chunk)
      const { mobile, password } = JSON.parse(Buffer.concat(chunks).toString())
      const passwordHash = createHash('sha256').update(String(password || '')).digest()
      let identity = String(mobile || '') === adminMobile && timingSafeEqual(passwordHash, adminPasswordHash)
        ? { name: 'Super Admin', role: 'Super Admin' } : null
      if (!identity) {
        const data = JSON.parse(select.get().data)
        const client = data.clients.find(row => row.status !== 'Archived' && row.phone === String(mobile || ''))
        const credential = client?.passwordCredential
        if (credential?.algorithm === 'PBKDF2-SHA-256' && credential.iterations === 210000 && /^[a-f0-9]{32}$/i.test(credential.salt || '') && /^[a-f0-9]{64}$/i.test(credential.hash || '')) {
          const candidate = pbkdf2Sync(String(password || ''), Buffer.from(credential.salt, 'hex'), credential.iterations, 32, 'sha256')
          if (timingSafeEqual(candidate, Buffer.from(credential.hash, 'hex'))) identity = { name: client.name, role: 'Client', clientId: client.id }
        }
      }
      if (!identity) return send(401, { error: 'Mobile number or password is incorrect.' })
      const token = randomBytes(32).toString('hex')
      sessions.set(token, { expires: Date.now() + 8 * 60 * 60 * 1000, ...identity })
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store',
        'Set-Cookie': `${cookieName}=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=28800` })
      return res.end(JSON.stringify({ authenticated: true, ...identity }))
    }
    if (req.url === '/api/auth/session' && req.method === 'GET') return send(200, sessionFor(req) || { authenticated: false })
    if (req.url === '/api/auth/logout' && req.method === 'POST') {
      const token = (req.headers.cookie || '').split(';').map(value => value.trim())
        .find(value => value.startsWith(cookieName + '='))?.slice(cookieName.length + 1)
      sessions.delete(token)
      res.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': `${cookieName}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0` })
      return res.end(JSON.stringify({ authenticated: false }))
    }
    if (!sessionFor(req)) return send(401, { error: 'Please sign in to continue.' })
    let result
    if (!(req.method === 'GET' && req.url === '/api/state')) {
      const action = routes.get(req.url)
      if (req.method !== 'POST' || !action) return send(404, { error: 'Unknown endpoint.' })
      if (req.headers['content-type']?.split(';')[0] !== 'application/json') return send(415, { error: 'JSON required.' })
      const chunks = []
      let size = 0
      for await (const chunk of req) {
        size += chunk.length
        if (size > 8 * 1024 * 1024) return send(413, { error: 'Request too large.' })
        chunks.push(chunk)
      }
      const args = JSON.parse(Buffer.concat(chunks).toString())
      if (!Array.isArray(args)) return send(400, { error: 'Expected an argument list.' })
      result = await action(...args)
    }
    const { revision, data } = select.get()
    const { archivedMaintenance, ...workspace } = domain.normalizeMachineState(JSON.parse(data))
    send(200, { revision, data: workspace, result })
  } catch (error) {
    send(400, { error: error.message })
  }
})
server.listen(Number(process.env.PORT || 4100), '127.0.0.1', () => console.log('Local API listening on port', server.address().port))
