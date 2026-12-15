app.get('/profile', async (req, res) => {
  const id = req.query.id;
  await fetch(`https://api.example.com/users/${id}`);
});
