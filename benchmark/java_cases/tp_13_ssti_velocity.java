import org.springframework.web.bind.annotation.*;
import org.apache.velocity.app.Velocity;
import java.io.StringWriter;
@RestController
public class SstiVelocity {
    @PostMapping("/render")
    public String render(@RequestBody String tpl) {
        StringWriter sw = new StringWriter();
        Velocity.evaluate(null, sw, "log", tpl);
        return sw.toString();
    }
}
