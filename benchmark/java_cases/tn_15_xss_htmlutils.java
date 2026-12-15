import javax.servlet.http.*;
import org.springframework.web.util.HtmlUtils;
public class XssEscaped extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String q = req.getParameter("q");
        resp.getWriter().println("<h1>" + HtmlUtils.htmlEscape(q) + "</h1>");
    }
}
