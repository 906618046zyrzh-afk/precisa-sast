import javax.servlet.http.*;
public class XssPlainText extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String q = req.getParameter("q");
        resp.setContentType("text/plain; charset=utf-8");
        resp.getWriter().println(q);
    }
}
