const { spawn } = require('child_process');
app.get('/ls', (req, res) => {
  spawn('ls', [req.query.dir], { shell: true });
});
