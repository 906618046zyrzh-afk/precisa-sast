import javax.servlet.http.*;
public class XssServlet extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String q = req.getParameter("q");
        resp.getWriter().println("<h1>Results for " + q + "</h1>");
    }
}
