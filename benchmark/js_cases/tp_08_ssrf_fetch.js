app.get('/proxy', async (req, res) => {
  await fetch(req.query.url);
});
