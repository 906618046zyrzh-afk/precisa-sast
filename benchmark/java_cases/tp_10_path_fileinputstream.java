import org.springframework.web.bind.annotation.*;
import java.io.*;
@RestController
public class PathFis {
    @GetMapping("/dl")
    public InputStream download(@RequestParam String file) throws Exception {
        File f = new File("/uploads", file);
        return new FileInputStream(f);
    }
}
