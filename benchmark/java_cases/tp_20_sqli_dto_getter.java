import org.springframework.web.bind.annotation.*;
import java.sql.*;

class SearchDto {
    private String keyword;
    private int pageSize;
    public String getKeyword() { return keyword; }
    public int getPageSize() { return pageSize; }
}

@RestController
public class DtoSqliCtrl {
    private Connection conn;
    @PostMapping("/search")
    public void search(@RequestBody SearchDto dto) throws Exception {
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM items WHERE title = '" + dto.getKeyword() + "'");
    }
}
