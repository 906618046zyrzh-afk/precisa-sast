import org.springframework.web.bind.annotation.*;
import org.springframework.expression.spel.standard.SpelExpressionParser;
@RestController
public class CodeiSpel {
    @GetMapping("/eval")
    public Object eval(@RequestParam String expr) {
        SpelExpressionParser parser = new SpelExpressionParser();
        return parser.parseExpression(expr).getValue();
    }
}
