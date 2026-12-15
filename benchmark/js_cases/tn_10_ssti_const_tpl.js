const ejs = require('ejs');
app.post('/render', (req, res) => {
  ejs.render('Hello <%= name %>', { name: req.body.name });
});
