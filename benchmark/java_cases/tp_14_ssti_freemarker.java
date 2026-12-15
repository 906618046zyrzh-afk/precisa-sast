import org.springframework.web.bind.annotation.*;
import freemarker.template.Template;
import java.io.StringReader;
@RestController
public class SstiFreemarker {
    @PostMapping("/tpl")
    public Object compile(@RequestBody String tpl) throws Exception {
        return new Template("inline", new StringReader(tpl), null);
    }
}
