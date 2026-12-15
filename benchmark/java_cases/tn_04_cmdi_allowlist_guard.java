import org.springframework.web.bind.annotation.*;
import java.util.*;
@RestController
public class CmdiAllowlist {
    private static final Set<String> ALLOWED = Set.of("status", "version");
    @GetMapping("/tool")
    public void run(@RequestParam String cmd) throws Exception {
        if (!ALLOWED.contains(cmd)) {
            throw new IllegalArgumentException("forbidden");
        }
        Runtime.getRuntime().exec("mytool " + cmd);
    }
}
