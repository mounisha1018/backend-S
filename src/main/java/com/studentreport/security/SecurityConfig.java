package com.studentreport.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@EnableMethodSecurity(prePostEnabled = true)
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthenticationFilter;
    private final UserDetailsServiceImpl userDetailsService;

    public SecurityConfig(JwtAuthenticationFilter jwtAuthenticationFilter, UserDetailsServiceImpl userDetailsService) {
        this.jwtAuthenticationFilter = jwtAuthenticationFilter;
        this.userDetailsService = userDetailsService;
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public DaoAuthenticationProvider authenticationProvider() {
        DaoAuthenticationProvider authProvider = new DaoAuthenticationProvider();
        authProvider.setUserDetailsService(userDetailsService);
        authProvider.setPasswordEncoder(passwordEncoder());
        return authProvider;
    }

    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration config) throws Exception {
        return config.getAuthenticationManager();
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
            .csrf(csrf -> csrf.disable())
            .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/auth/**").permitAll()

                .requestMatchers(HttpMethod.POST, "/api/students/**").hasRole("TEACHER")
                .requestMatchers(HttpMethod.PUT, "/api/students/**").hasRole("TEACHER")
                .requestMatchers(HttpMethod.DELETE, "/api/students/**").hasRole("TEACHER")

                .requestMatchers(HttpMethod.POST, "/api/attendance/**").hasRole("TEACHER")
                .requestMatchers(HttpMethod.PUT, "/api/attendance/**").hasRole("TEACHER")
                .requestMatchers(HttpMethod.DELETE, "/api/attendance/**").hasRole("TEACHER")

                .requestMatchers(HttpMethod.POST, "/api/reports/**").hasRole("TEACHER")
                .requestMatchers(HttpMethod.PUT, "/api/reports/**").hasRole("TEACHER")
                .requestMatchers(HttpMethod.DELETE, "/api/reports/**").hasRole("TEACHER")

                .requestMatchers("/api/analytics/**").hasRole("TEACHER")

                .requestMatchers(HttpMethod.GET, "/api/students/**").hasAnyRole("TEACHER", "STUDENT", "PARENT")
                .requestMatchers(HttpMethod.GET, "/api/attendance/**").hasAnyRole("TEACHER", "STUDENT", "PARENT")
                .requestMatchers(HttpMethod.GET, "/api/reports/**").hasAnyRole("TEACHER", "STUDENT", "PARENT")

                .anyRequest().authenticated()
            )
            .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }
}
