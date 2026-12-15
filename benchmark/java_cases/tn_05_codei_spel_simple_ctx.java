import org.springframework.web.bind.annotation.*;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;
@RestController
public class CodeiSpelSafe {
    @GetMapping("/eval")
    public Object eval(@RequestParam String expr) {
        SpelExpressionParser parser = new SpelExpressionParser();
        SimpleEvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();
        return parser.parseExpression(expr).getValue(ctx);
    }
}
