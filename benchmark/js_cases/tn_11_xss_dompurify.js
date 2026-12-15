app.get('/greet', (req, res) => {
  const clean = DOMPurify.sanitize(req.query.name);
  res.send(`<h1>Hello ${clean}</h1>`);
});
