import javax.servlet.http.*;
import javax.xml.parsers.*;
public class XxeDocBuilder extends HttpServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        DocumentBuilder db = dbf.newDocumentBuilder();
        db.parse(req.getInputStream());
    }
}
