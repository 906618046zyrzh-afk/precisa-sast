import org.springframework.web.bind.annotation.*;
import java.net.*;
import java.util.*;
@RestController
public class SsrfAllowlist {
    private static final Set<String> ALLOWED = Set.of("https://a.example.com/feed");
    @GetMapping("/fetch")
    public Object fetch(@RequestParam String target) throws Exception {
        if (!ALLOWED.contains(target)) {
            return null;
        }
        return new URL(target).openStream();
    }
}
