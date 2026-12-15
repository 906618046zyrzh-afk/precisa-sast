import org.springframework.web.bind.annotation.*;
import java.sql.*;
@RestController
public class SqliIntParam {
    private Connection conn;
    @GetMapping("/user")
    public void find(@RequestParam int id) throws Exception {
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM users WHERE id = " + id);
    }
}
