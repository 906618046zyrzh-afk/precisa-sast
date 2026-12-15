import org.springframework.web.bind.annotation.*;
import org.apache.velocity.app.Velocity;
import java.io.StringWriter;
@RestController
public class SstiConst {
    @GetMapping("/render")
    public String render(@RequestParam String name) {
        StringWriter sw = new StringWriter();
        Velocity.evaluate(null, sw, "log", "Hello $name");
        return sw.toString();
    }
}
