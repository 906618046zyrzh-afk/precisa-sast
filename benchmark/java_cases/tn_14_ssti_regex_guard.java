import org.springframework.web.bind.annotation.*;
import org.apache.velocity.app.Velocity;
import java.io.StringWriter;
@RestController
public class SstiRegexSafe {
    @PostMapping("/render")
    public String render(@RequestBody String tpl) {
        if (!tpl.matches("^[a-zA-Z0-9_ ]+$")) {
            throw new IllegalArgumentException("bad template");
        }
        StringWriter sw = new StringWriter();
        Velocity.evaluate(null, sw, "log", tpl);
        return sw.toString();
    }
}
