app.post('/load', (req, res) => {
  const obj = JSON.parse(req.body.payload);
  res.json(obj);
});
