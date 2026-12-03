package org.t246osslab.easybuggy4sb;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import org.junit.Test;

/**
 * Regression tests for the dangerous file inclusion fix in
 * eb/v1/dfi/includable.jsp: the "template" request parameter must only select
 * from an allowlist of fixed local templates and must never be used as the
 * import URL.
 */
public class DangerousFileInclusionTests {

    private static final Path JSP = Paths.get("src/main/webapp/eb/v1/dfi/includable.jsp");

    private static String readJsp() throws IOException {
        return new String(Files.readAllBytes(JSP), StandardCharsets.UTF_8);
    }

    @Test
    public void importUrlIsNotTakenFromRequestParameter() throws IOException {
        String jsp = readJsp();
        assertFalse(jsp.contains("request.getParameter"));
        assertFalse(jsp.contains("<c:import url=\"${"));
    }

    @Test
    public void onlyAllowlistedTemplatesAreImported() throws IOException {
        String jsp = readJsp();
        for (String template : new String[] { "style_bootstrap.html", "style_google_mdl.html",
                "style_materialize.html" }) {
            assertTrue(jsp.contains("${param.template == '" + template + "'}"));
            assertTrue(jsp.contains("<c:import url=\"" + template + "\" />"));
            assertTrue(Files.exists(JSP.resolveSibling(template)));
        }
    }
}
