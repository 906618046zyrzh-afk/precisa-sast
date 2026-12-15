import org.springframework.web.bind.annotation.*;
import java.sql.*;
@RestController
public class SqilConcat {
    private Connection conn;
    @GetMapping("/user")
    public void find(@RequestParam String username) throws Exception {
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM users WHERE username = '" + username + "'");
    }
}
