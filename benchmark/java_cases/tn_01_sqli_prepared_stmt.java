import org.springframework.web.bind.annotation.*;
import java.sql.*;
@RestController
public class SqliPrepared {
    private Connection conn;
    @GetMapping("/user")
    public void find(@RequestParam String username) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE username = ?");
        ps.setString(1, username);
        ps.executeQuery();
    }
}
