const fs = require('fs');
const path = require('path');
app.get('/file', (req, res) => {
  const p = path.join('/var/data', req.query.name);
  fs.readFileSync(p);
});
