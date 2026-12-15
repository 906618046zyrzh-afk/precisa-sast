import org.springframework.web.bind.annotation.*;
import java.util.*;

@RestController
public class Tp26PrivateSqlWrapper {
    private CorpDbUtil corpDb;

    @GetMapping("/report/orders")
    public List<Map<String, Object>> query(@RequestParam String status) {
        String sql = "SELECT id, amount FROM orders WHERE status = '" + status + "'";
        return corpDb.execSqlQueryToMap(sql, Collections.emptyMap());
    }
}
