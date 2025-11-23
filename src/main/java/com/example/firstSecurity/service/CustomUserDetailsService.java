package com.example.firstSecurity.service;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import com.example.firstSecurity.entity.User;
import com.example.firstSecurity.repository.UserRepository;

/**
 * Loads user details from DB and returns a UserDetails instance.
 * This is used by DaoAuthenticationProvider (the authentication provider).
 */

@Service
public class CustomUserDetailsService implements UserDetailsService {
	

    @Autowired
    private UserRepository userRepository;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        // load user entity from DB
        User user = userRepository.findByUsername(username);
        if (user == null) {
            // Spring expects UsernameNotFoundException for missing user
            throw new UsernameNotFoundException("User not found: " + username);
        }
        // wrap entity into Spring Security UserDetails
        return new CustomUserDetails(user);
    }

}
