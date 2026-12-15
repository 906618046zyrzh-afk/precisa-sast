import org.springframework.web.bind.annotation.*;
import org.apache.commons.io.FilenameUtils;
import java.nio.file.*;
@RestController
public class PathFilenameUtilsSafe {
    @GetMapping("/file")
    public String read(@RequestParam String name) throws Exception {
        String safe = FilenameUtils.getName(name);
        return Files.readString(Paths.get("/var/data", safe));
    }
}
