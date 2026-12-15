import org.springframework.web.bind.annotation.*;
import java.sql.*;

class SafeSearchDto {
    private String keyword;
    private int pageSize;
    public int getPageSize() { return pageSize; }
}

@RestController
public class DtoSafeCtrl {
    private Connection conn;
    @PostMapping("/search")
    public void search(@RequestBody SafeSearchDto dto) throws Exception {
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM items LIMIT " + dto.getPageSize());
    }
}
