import org.springframework.web.bind.annotation.*;
import org.springframework.jdbc.core.JdbcTemplate;
@RestController
public class SqliInterproc {
    private JdbcTemplate jdbcTemplate;
    private String buildSql(String col) {
        StringBuilder sb = new StringBuilder();
        sb.append("SELECT * FROM items ORDER BY ");
        sb.append(col);
        return sb.toString();
    }
    @GetMapping("/items")
    public Object list(@RequestParam String sort) {
        String q = buildSql(sort);
        return jdbcTemplate.queryForList(q);
    }
}
