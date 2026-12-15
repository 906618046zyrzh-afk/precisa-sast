app.get('/user', (req, res) => {
  const { name } = req.query;
  db.query('SELECT * FROM users WHERE name = $1', [name]);
});
