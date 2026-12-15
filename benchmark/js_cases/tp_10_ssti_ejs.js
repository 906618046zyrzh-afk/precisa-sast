const ejs = require('ejs');
app.post('/render', (req, res) => {
  ejs.render(req.body.tpl, { user: 'alice' });
});
