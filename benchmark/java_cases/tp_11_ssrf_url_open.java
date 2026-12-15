import org.springframework.web.bind.annotation.*;
import java.net.*;
@RestController
public class SsrfUrl {
    @GetMapping("/fetch")
    public Object fetch(@RequestParam String target) throws Exception {
        URL u = new URL(target);
        return u.openStream();
    }
}
