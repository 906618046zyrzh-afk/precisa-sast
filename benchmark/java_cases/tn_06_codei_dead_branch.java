import org.springframework.web.bind.annotation.*;
import javax.script.*;
@RestController
public class CodeiDead {
    @PostMapping("/run")
    public Object run(@RequestBody String script) throws Exception {
        ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");
        if (false) {
            return engine.eval(script);
        }
        return "disabled";
    }
}
