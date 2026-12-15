app.post('/eval', (req, res) => {
  const expr = req.body.expr;
  if (false) {
    eval(expr);
  }
});
