import org.springframework.web.bind.annotation.*;
import java.io.*;
import java.nio.file.*;
@RestController
public class PathCanonicalSafe {
    private static final String BASE = "/var/data/";
    @GetMapping("/file")
    public String read(@RequestParam String name) throws Exception {
        File f = new File(BASE, name);
        if (!f.getCanonicalPath().startsWith(BASE)) {
            throw new SecurityException("path traversal blocked");
        }
        return Files.readString(f.toPath());
    }
}
