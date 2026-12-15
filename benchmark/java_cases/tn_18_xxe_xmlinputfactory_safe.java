import javax.servlet.http.*;
import javax.xml.stream.*;
public class XxeSafeStax extends HttpServlet {
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        XMLInputFactory xif = XMLInputFactory.newInstance();
        xif.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        xif.createXMLStreamReader(req.getInputStream());
    }
}
