package com.example.firstSecurity.service;


import org.springframework.security.authentication.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

import com.example.firstSecurity.entity.User;
import com.example.firstSecurity.repository.UserRepository;

/**
 * Business service for register + login operations.
 * - register: encodes password and saves user
 * - login: authenticates credentials and returns JWT on success
 *
 * Uses AuthenticationManager to delegate authentication (calls our DaoAuthenticationProvider).
 */
@Service
public class UserService {
	

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private BCryptPasswordEncoder passwordEncoder;

    @Autowired
    private AuthenticationManager authenticationManager;

    @Autowired
    private JwtService jwtService;

    /**
     * Register user: encode password and save.
     */
    public User register(User user) {
        // encode password (BCrypt)
        user.setPassword(passwordEncoder.encode(user.getPassword()));
        return userRepository.save(user);
    }

    /**
     * Verify credentials and return generated JWT on success.
     */
    public String verify(User user) {
        // create authentication token (username + raw password)
        UsernamePasswordAuthenticationToken authRequest =
                new UsernamePasswordAuthenticationToken(user.getUsername(), user.getPassword());

        // authenticate (will call CustomUserDetailsService + BCrypt check)
        Authentication auth = authenticationManager.authenticate(authRequest);

        if (auth.isAuthenticated()) {
            // generate and return JWT using subject = username
            return jwtService.generateToken(user.getUsername());
        }

        // If not authenticated, return null or throw exception (customize as needed)
        return null;
    }

}
