import org.springframework.web.bind.annotation.*;
import java.sql.*;

interface OrderService {
    void findOrder(String code) throws Exception;
}

class OrderServiceImpl implements OrderService {
    private Connection conn;
    public void findOrder(String code) throws Exception {
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM orders WHERE code = '" + code + "'");
    }
}

@RestController
public class OrderIfaceCtrl {
    private final OrderService orderService;
    @GetMapping("/order")
    public void get(@RequestParam String code) throws Exception {
        orderService.findOrder(code);
    }
}
