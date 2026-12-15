function buildQuery(col: string): string {
  return "SELECT * FROM orders ORDER BY " + col;
}
app.get('/orders', (req, res) => {
  const q = buildQuery(req.query.sort);
  pool.query(q);
});
