const { exec } = require('child_process');
const ALLOWED = ['status', 'version'];
app.get('/tool', (req, res) => {
  const cmd = req.query.cmd;
  if (!ALLOWED.includes(cmd)) return res.status(403).end();
  exec('mytool ' + cmd);
});
