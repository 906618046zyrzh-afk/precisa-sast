import org.springframework.web.bind.annotation.*;
import java.nio.file.*;
@RestController
public class PathFiles {
    @GetMapping("/file")
    public String read(@RequestParam String name) throws Exception {
        return Files.readString(Paths.get("/var/data", name));
    }
}
