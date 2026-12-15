app.post('/eval', (req, res) => {
  const expr = req.body.expr;
  eval(expr);
});
