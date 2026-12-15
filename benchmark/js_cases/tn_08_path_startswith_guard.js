const fs = require('fs');
const path = require('path');
const BASE = '/var/data/';
app.get('/file', (req, res) => {
  const resolved = path.resolve(BASE, req.query.name);
  if (!resolved.startsWith(BASE)) {
    return res.status(403).end();
  }
  fs.readFileSync(resolved);
});
