package com.example.firstSecurity.config;

import java.io.IOException;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import com.example.firstSecurity.service.JwtService;

import jakarta.servlet.*;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Filter that runs once per request and:
 * - extracts Bearer token from Authorization header
 * - validates token
 * - if valid, sets Authentication into SecurityContext
 */
@Component
public class JwtAuthenticationFilter  extends OncePerRequestFilter {
	
	
	 	@Autowired
	    private JwtService jwtService;

	    // our DB-backed UserDetailsService
	    @Autowired
	    private UserDetailsService userDetailsService;
	    
	    

	    @Override
	    protected void doFilterInternal(HttpServletRequest request,
	                                    HttpServletResponse response,
	                                    FilterChain filterChain)
	            throws ServletException, IOException {
	    	
	    	// ✔ Add debug print here (FIRST LINE)
	        System.out.println("JWT FILTER TRIGGERED → " + request.getRequestURI());
	        
	        
	        // ========================= DEBUG START ===============================
	        System.out.println("\n================= JWT FILTER START =================");
	        System.out.println("Request URI → " + request.getRequestURI());
	        System.out.println("HTTP Method → " + request.getMethod());
	        System.out.println("Auth Header → " + request.getHeader("Authorization"));
	        System.out.println("Session ID → " + request.getRequestedSessionId());
	        // =====================================================================
	    	

	        // Get Authorization header
	        String authHeader = request.getHeader("Authorization");

	        // If missing or doesn't start with "Bearer ", continue filter chain
	        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
	        	
	        	
	        	System.out.println("No Bearer token found → skipping JWT filter.");
	            System.out.println("================== JWT FILTER END ==================\n");
	            
	            filterChain.doFilter(request, response);
	            return;
	        }

	        // Extract token and username
	        String token = authHeader.substring(7);
	        System.out.println("Extracted Token → " + token);

	        // String username = jwtService.extractUsername(token);
	        String username = null;
	        try {
	            username = jwtService.extractUsername(token);
	            System.out.println("Username extracted from token → " + username);
	        } catch (Exception e) {
	            System.out.println("❌ ERROR extracting username → " + e.getMessage());
	        }

	        // If username found and no authentication present in context, validate token
	        if (username != null && SecurityContextHolder.getContext().getAuthentication() == null) {
	        	
	        	
	        	 System.out.println("Loading user from DB for username → " + username);

	            UserDetails userDetails = userDetailsService.loadUserByUsername(username);
	            
	            
	            boolean isValid = jwtService.isTokenValid(token, userDetails);
	            System.out.println("Token Validity → " + isValid);
	            
	            // If token is valid for this user, create auth token and set in context
	            if (isValid) {
	            	
	            	System.out.println("Creating Spring Security authentication object.");

	                UsernamePasswordAuthenticationToken authToken =
	                        new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());

	                authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
	                
	                System.out.println("Authentication BEFORE setting → " +
	                        SecurityContextHolder.getContext().getAuthentication());

	                SecurityContextHolder.getContext().setAuthentication(authToken);
	                

	                System.out.println("Authentication AFTER setting → " +
	                        SecurityContextHolder.getContext().getAuthentication());
	            }else {
	                System.out.println("❌ Token invalid → Authentication NOT set.");
	            }
	        } else {
	            System.out.println("Username is null OR authentication already exists.");
	        }
	        
	        
	        System.out.println("================== JWT FILTER END ==================\n");


	        // continue filter chain
	        filterChain.doFilter(request, response);
	    }

}
