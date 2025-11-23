package com.example.firstSecurity.service;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import com.example.firstSecurity.entity.User;

import java.util.Collection;
import java.util.Collections;



/**
 * Adapter between our User entity and Spring Security's UserDetails.
 * For simplicity this example provides no roles (empty authorities).
 */
public class CustomUserDetails implements UserDetails {
	
	private static final long serialVersionUID = 1L;

	

    private final User user;

    public CustomUserDetails(User user) {
        this.user = user;
    }

    // No roles/authorities for now.
    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return Collections.emptyList();
    }

    // Return encoded password from DB (BCrypt)
    @Override
    public String getPassword() {
        return user.getPassword();
    }

    // Return username (unique)
    @Override
    public String getUsername() {
        return user.getUsername();
    }

    // All account checks return true (not expired/locked)
    @Override
    public boolean isAccountNonExpired() { return true; }

    @Override
    public boolean isAccountNonLocked() { return true; }

    @Override
    public boolean isCredentialsNonExpired() { return true; }

    @Override
    public boolean isEnabled() { return true; }

}
