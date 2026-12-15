import axios from 'axios';
app.get('/fetch', async (req, res) => {
  await axios.get(req.query.target);
});
