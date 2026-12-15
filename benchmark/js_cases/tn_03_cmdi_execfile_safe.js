const { execFile } = require('child_process');
app.get('/ls', (req, res) => {
  execFile('ls', ['-la', req.query.dir]);
});
