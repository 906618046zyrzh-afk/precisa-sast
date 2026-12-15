import org.springframework.web.bind.annotation.*;
import java.util.*;

@RestController
public class Tn26PrivateSqlParameterized {
    private CorpDbUtil corpDb;

    @GetMapping("/report/orders")
    public List<Map<String, Object>> query(@RequestParam String status) {
        String sql = "SELECT id, amount FROM orders WHERE status = ?";
        Map<String, Object> params = new HashMap<>();
        params.put("status", status);
        return corpDb.execSqlQueryToMap(sql, params);
    }
}
