package com.manada.usuarios.dto;

import lombok.Data;

@Data
public class LoginRequestDTO {
    private String username;

    private String password;
}
