app.get('/api', (req, res) => {
  res.json({ name: req.query.name });
});
