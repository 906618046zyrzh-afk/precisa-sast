import org.springframework.web.bind.annotation.*;
import javax.script.*;
@RestController
public class CodeiScript {
    @PostMapping("/run")
    public Object run(@RequestBody String script) throws Exception {
        ScriptEngineManager mgr = new ScriptEngineManager();
        ScriptEngine engine = mgr.getEngineByName("js");
        return engine.eval(script);
    }
}
