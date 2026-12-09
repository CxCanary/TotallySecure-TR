package org.t246osslab.easybuggy4sb;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Collections;
import java.util.List;
import java.util.Locale;

import org.junit.Before;
import org.junit.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.context.MessageSource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.servlet.ModelAndView;
import org.t246osslab.easybuggy4sb.core.model.User;
import org.t246osslab.easybuggy4sb.vulnerabilities.SQLInjectionController;

/**
 * Regression tests for the SQL injection fix in SQLInjectionController: the
 * name/password request parameters must be bound as query parameters and never
 * be concatenated into the SQL text.
 */
public class SQLInjectionControllerTests {

    private SQLInjectionController controller;
    private JdbcTemplate jdbcTemplate;

    @Before
    public void setUp() {
        controller = new SQLInjectionController();
        jdbcTemplate = mock(JdbcTemplate.class);
        ReflectionTestUtils.setField(controller, "jdbcTemplate", jdbcTemplate);
        ReflectionTestUtils.setField(controller, "msg", mock(MessageSource.class));
    }

    @SuppressWarnings("unchecked")
    private void runWith(String name, String password) {
        User user = new User();
        user.setName("admin");
        when(jdbcTemplate.query(anyString(), any(RowMapper.class), any(Object[].class)))
                .thenReturn(Collections.singletonList(user));
        ModelAndView mav = controller.process(name, password, new ModelAndView(), new MockHttpServletRequest("POST", "/sqlijc"),
                Locale.ENGLISH);
        List<User> users = (List<User>) mav.getModel().get("userList");
        assertEquals(1, users.size());
    }

    @SuppressWarnings("unchecked")
    private String capturedSql(String name, String password) {
        ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
        verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), eq(name), eq(password));
        return sql.getValue();
    }

    @Test
    public void maliciousNameIsBoundAsParameterNotConcatenated() {
        String payload = "' OR '1'='1";
        String password = "password1";
        runWith(payload, password);
        String sql = capturedSql(payload, password);
        assertFalse(sql.contains(payload));
        assertFalse(sql.contains("1'='1"));
        assertEquals("SELECT name, secret from USERS where name=? or password=?", sql);
    }

    @Test
    public void maliciousPasswordIsBoundAsParameterNotConcatenated() {
        String name = "admin";
        String payload = "x' OR 'a'='a' --";
        runWith(name, payload);
        String sql = capturedSql(name, payload);
        assertFalse(sql.contains(payload));
        assertTrue(sql.contains("name=?"));
        assertTrue(sql.contains("password=?"));
    }

    @Test
    @SuppressWarnings("unchecked")
    public void legitimateInputIsPassedAsBoundArguments() {
        runWith("admin", "password1");
        assertEquals("SELECT name, secret from USERS where name=? or password=?",
                capturedSql("admin", "password1"));
    }

    @Test
    @SuppressWarnings("unchecked")
    public void shortPasswordNeverReachesDatabase() {
        controller.process("admin", "short", new ModelAndView(), new MockHttpServletRequest("GET", "/sqlijc"),
                Locale.ENGLISH);
        verify(jdbcTemplate, never()).query(anyString(), any(RowMapper.class), any(Object[].class));
    }
}
