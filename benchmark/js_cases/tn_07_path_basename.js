const fs = require('fs');
const path = require('path');
app.get('/file', (req, res) => {
  const safe = path.basename(req.query.name);
  fs.readFileSync(path.join('/var/data', safe));
});
