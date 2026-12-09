package org.t246osslab.easybuggy4sb;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.verify;

import java.util.Collections;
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
import org.t246osslab.easybuggy4sb.vulnerabilities.SQLInjectionController;

/**
 * Regression tests for the SQL injection fix in SQLInjectionController: the
 * "name" and "password" request parameters must be bound as query parameters
 * and never be concatenated into the SQL text.
 */
public class SQLInjectionTests {

    private static final String EXPECTED_SQL = "SELECT name, secret from USERS where name=? or password=?";

    private JdbcTemplate jdbcTemplate;
    private SQLInjectionController controller;

    @Before
    public void setUp() {
        jdbcTemplate = mock(JdbcTemplate.class);
        controller = new SQLInjectionController();
        ReflectionTestUtils.setField(controller, "jdbcTemplate", jdbcTemplate);
        ReflectionTestUtils.setField(controller, "msg", mock(MessageSource.class));
    }

    private ModelAndView call(String name, String password) {
        return controller.process(name, password, new ModelAndView(), new MockHttpServletRequest("POST", "/sqlijc"),
                Locale.ENGLISH);
    }

    @Test
    public void maliciousInputIsBoundAsParametersNotConcatenated() {
        String maliciousName = "admin' --";
        String maliciousPassword = "' or '1'='1";
        org.mockito.Mockito.when(jdbcTemplate.query(any(String.class), any(RowMapper.class), eq(maliciousName),
                eq(maliciousPassword))).thenReturn(Collections.emptyList());

        call(maliciousName, maliciousPassword);

        ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
        verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), eq(maliciousName), eq(maliciousPassword));
        assertEquals(EXPECTED_SQL, sql.getValue());
        assertFalse(sql.getValue().contains(maliciousName));
        assertFalse(sql.getValue().contains(maliciousPassword));
    }

    @Test
    public void benignInputIsAlsoParameterized() {
        org.mockito.Mockito.when(
                jdbcTemplate.query(any(String.class), any(RowMapper.class), eq("alice"), eq("password1")))
                .thenReturn(Collections.emptyList());

        call("alice", "password1");

        ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
        verify(jdbcTemplate).query(sql.capture(), any(RowMapper.class), eq("alice"), eq("password1"));
        assertTrue(sql.getValue().contains("name=?"));
        assertTrue(sql.getValue().contains("password=?"));
    }

    @Test
    public void shortPasswordNeverReachesDatabase() {
        call("alice", "short");

        verifyNoMoreInteractions(jdbcTemplate);
    }
}
