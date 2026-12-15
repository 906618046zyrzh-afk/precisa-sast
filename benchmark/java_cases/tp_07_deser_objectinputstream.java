import javax.servlet.http.*;
import java.io.*;
public class DeserOis extends HttpServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(req.getInputStream());
        ois.readObject();
    }
}
