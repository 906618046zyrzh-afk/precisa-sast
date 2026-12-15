import org.springframework.web.bind.annotation.*;
import java.sql.*;

interface SafeOrderService {
    void findOrder(String code) throws Exception;
}

class SafeOrderServiceImpl implements SafeOrderService {
    private Connection conn;
    public void findOrder(String code) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM orders WHERE code = ?");
        ps.setString(1, code);
        ps.executeQuery();
    }
}

@RestController
public class SafeOrderIfaceCtrl {
    private final SafeOrderService orderService;
    @GetMapping("/order")
    public void get(@RequestParam String code) throws Exception {
        orderService.findOrder(code);
    }
}
