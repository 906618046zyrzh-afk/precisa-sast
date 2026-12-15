import javax.servlet.http.*;
import javax.xml.parsers.*;
public class XxeSax extends HttpServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        SAXParserFactory spf = SAXParserFactory.newInstance();
        SAXParser sp = spf.newSAXParser();
        sp.parse(req.getInputStream(), null);
    }
}
