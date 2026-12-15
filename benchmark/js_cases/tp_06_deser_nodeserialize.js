const serialize = require('node-serialize');
app.post('/load', (req, res) => {
  serialize.unserialize(req.body.payload);
});
