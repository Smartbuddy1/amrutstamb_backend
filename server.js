import { createServer } from 'node:http'
import { mkdirSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import * as domain from './services/domain.js'
import { seed } from './mock/seed.js'

mkdirSync(new URL('./data/', import.meta.url), { recursive: true })
const db = new DatabaseSync(process.env.AMRUT_DB || fileURLToPath(new URL('./data/amrut.sqlite', import.meta.url)))
db.exec('CREATE TABLE IF NOT EXISTS workspace (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, data TEXT NOT NULL)')
const select = db.prepare('SELECT revision, data FROM workspace WHERE id=1')
if (!select.get()) db.prepare('INSERT INTO workspace VALUES (1, 0, ?)').run(JSON.stringify(seed()))
const update = db.prepare('UPDATE workspace SET data=?, revision=revision+1 WHERE id=1')
domain.useDatabase({
  read: () => JSON.parse(select.get().data),
  write: data => update.run(JSON.stringify(data)),
})
const methods = {
  clients: ['save', 'archive'], projects: ['save', 'update'],
  devices: ['save', 'register', 'update', 'changePcb', 'assign', 'simulate'],
  configuration: ['save'], qr: ['update', 'scan'], payments: ['begin', 'reconcile'],
  maintenance: ['save'], notifications: ['mark'], users: ['save'], settings: ['save', 'reset'],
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
    send(200, { revision, data: JSON.parse(data), result })
  } catch (error) {
    send(400, { error: error.message })
  }
})
server.listen(Number(process.env.PORT || 4100), '127.0.0.1', () => console.log('Local API listening on port', server.address().port))
